//! The service thread: one event loop over the listening sockets, the
//! clients' TCP connections and the exchanges with upstream servers.
//!
//! A query is answered from the local names, then from the cache; on a
//! miss the rules block it or pick the upstream group it is forwarded to.
//! What differs from client to client is told apart by [`crate::clients`].
//! Everything here runs on the one thread, so nothing is locked. The loop
//! sleeps without a timeout unless a forwarded query or a connection is
//! waiting for something. Servers over TLS are asked through
//! [`crate::secure`].

use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BinaryHeap, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use socket2::{Domain, Protocol, Socket, Type};

use veer_plugin::service::{Inbox, Reply, ServiceThread};
use veer_plugin::{json, Error, Host, Result, Value};

use crate::cache::{Answer, Cache, Hit, Route};
use crate::clients::{self, Follow, View, Views};
use crate::config::{self, Config, Group, Listen, Strategy};
use crate::exits::{self, Exits};
use crate::follow::GROUP_PREFIX;
use crate::querylog::{QueryLog, Seen, Wanted};
use crate::secure::Links;
use crate::wire::{self, Asker, Edns, Query, Rejected, Response, FLAG_CD, FLAG_TC, HEADER_LEN, KEY_TAIL, RCODE_NOERROR, RCODE_NXDOMAIN, RCODE_SERVFAIL};

const WAKE: Token = Token(usize::MAX);
/// A token is a number times [`KINDS`] plus what its socket is for.
pub const KINDS: usize = 8;
const KIND_UDP: usize = 0;
const KIND_TCP: usize = 1;
const KIND_CLIENT: usize = 2;
const KIND_UPSTREAM: usize = 3;
/// The sockets of [`Links`].
pub const KIND_LINK: usize = 4;
pub const KIND_NAME: usize = 5;

/// How long a forwarded query may take before its askers get SERVFAIL.
pub const QUERY_DEADLINE: Duration = Duration::from_secs(5);
/// A repeated question finds its query still under way: ask upstream again
/// if the last send is at least this old.
const RESEND_AFTER: Duration = Duration::from_millis(800);
pub const MAX_INFLIGHT: usize = 512;
/// Every exchange with an upstream holds one socket. The limit keeps the
/// service well under the process's file descriptor limit.
const MAX_EXCHANGES: usize = 512;
/// What one client may have of them: names that nobody answers for keep
/// their places until the deadline, and the other clients need some. With
/// that many exchanges its further questions have one at a time.
const CLIENT_INFLIGHT: usize = MAX_INFLIGHT / 4;
const CLIENT_EXCHANGES: usize = MAX_EXCHANGES / 2;
const MAX_WAITERS: usize = 64;
/// Questions under way that nobody waits for: cached answers asked for anew.
const MAX_REFRESHES: usize = 32;
pub const MAX_CLIENTS: usize = 64;
const CLIENT_IDLE: Duration = Duration::from_secs(10);
const CLIENT_OUTPUT_LIMIT: usize = 256 * 1024;
/// A client that has yet to take this much is not read from until it has.
const CLIENT_OUTPUT_HIGH: usize = CLIENT_OUTPUT_LIMIT / 2;
/// Datagrams taken from one socket, connections accepted on one, or reads of
/// [`QUERY_BUFFER`] from one client, before the others get their turn.
const UDP_BATCH: usize = 128;
const ACCEPT_BATCH: usize = 32;
const CLIENT_BATCH: usize = 4;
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
    /// Of the configuration it runs on, replace whom to follow, and the
    /// groups after the `configured` ones; answers whether it did.
    Follow { configured: usize, groups: Vec<Group>, follow: Follow, reply: Reply<bool> },
    Stats(Reply<Value>),
    /// Resolve a question (in wire form) the way a client's would be: that
    /// of the one with this address on the interface with this index, or of
    /// one no rule or exit knows.
    Lookup(Vec<u8>, Option<(u32, IpAddr)>, Reply<Lookup>),
    /// Empty the cache; answers with the number of entries dropped.
    Flush(Reply<usize>),
    /// A part of the query log.
    Log(Wanted, Reply<Value>),
    ClearLog(Reply<usize>),
    /// Where the addresses of `through_exit` groups go from now on.
    Exits(Option<Box<Exits>>, Reply<()>),
    /// Panic on the service thread, the way a bug would end it.
    #[cfg(test)]
    Panic,
    /// Do nothing until the other end is gone, as when the thread is busy.
    #[cfg(test)]
    Hold(std::sync::mpsc::Receiver<()>),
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
    /// The cache, past the answer's TTL; a newer one is being asked for.
    Stale,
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
            Source::Stale => "stale",
            Source::Blocked => "blocked",
            Source::Upstream => "upstream",
            Source::Failed => "failed",
        }
    }
}

/// The result of [`Control::Lookup`].
pub struct Lookup {
    pub source: Source,
    pub server: Option<Arc<str>>,
    /// The rule set that blocked the name.
    pub rule: Option<String>,
    /// The upstream group the query went to, or the cached answer came from.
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
    /// The index of the interface it connected on.
    interface: u32,
    peer: IpAddr,
    input: Vec<u8>,
    output: Vec<u8>,
    sent: usize,
    active: Instant,
    writing: bool,
    /// Its last turn ended before everything it sent was read.
    unread: bool,
    /// It sends nothing more, but may still wait for answers.
    ended: bool,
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
    /// How much of its answers it has yet to take.
    fn unsent(&self) -> usize {
        self.output.len() - self.sent
    }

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
        if self.unsent() > CLIENT_OUTPUT_LIMIT {
            return false;
        }
        let waiting = self.unsent() > 0;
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
    /// On a connection of [`Links`], which knows it by its token.
    Secure,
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
    Tcp { client: usize, peer: IpAddr },
    Lookup { reply: Reply<Lookup> },
}

impl Origin {
    /// The address of the client that asks.
    fn client(&self) -> Option<IpAddr> {
        match self {
            Origin::Udp { peer, .. } => Some(peer.ip()),
            Origin::Tcp { peer, .. } => Some(*peer),
            Origin::Lookup { .. } => None,
        }
    }
}

/// Someone waiting for a forwarded query.
struct Waiter {
    origin: Origin,
    since: Instant,
    id: u16,
    flags: u16,
    edns: Option<Edns>,
    question: Box<[u8]>,
}

impl Waiter {
    fn new(query: &Query, origin: Origin, since: Instant) -> Waiter {
        Waiter { origin, since, id: query.id, flags: query.flags, edns: query.edns, question: query.question.into() }
    }

    fn asker(&self) -> Asker<'_> {
        Asker { id: self.id, flags: self.flags, edns: self.edns, question: &self.question }
    }

    /// The same client asking again while its first query is under way.
    fn repeats(&self, other: &Waiter) -> bool {
        self.id == other.id
            && match (&self.origin, &other.origin) {
                (Origin::Udp { listener: a, peer: b }, Origin::Udp { listener: c, peer: d }) => a == c && b == d,
                (Origin::Tcp { client: a, .. }, Origin::Tcp { client: b, .. }) => a == b,
                _ => false,
            }
    }
}

/// A question under way upstream and everyone waiting for it.
struct Pending {
    key: Box<[u8]>,
    /// The client that asked first; none for a renewal or a lookup.
    client: Option<IpAddr>,
    /// The upstream group asked.
    group: usize,
    /// The rule set that chose it ([`Route::rule`]).
    rule: u16,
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

/// Whether this is the group of a followed exit.
fn is_exit(group: &Group) -> bool {
    group.key.starts_with(GROUP_PREFIX)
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
    Link(usize),
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Timer {
    at: Instant,
    sequence: u64,
    kind: TimerKind,
}

struct ServerStats {
    name: Arc<str>,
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
    /// What was wrong with the connection to it, until it answers again.
    error: String,
}

impl ServerStats {
    fn new(server: &config::Server) -> ServerStats {
        ServerStats {
            name: server.to_string().into(),
            sent: 0,
            answered: 0,
            failed: 0,
            timeouts: 0,
            total_micros: 0,
            last_micros: 0,
            strikes: 0,
            demoted_until: None,
            error: String::new(),
        }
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
    /// Answers given past their TTL.
    stale: u64,
    /// Cached answers asked for anew.
    refreshes: u64,
    /// Per upstream group, per server.
    groups: Vec<Vec<ServerStats>>,
    /// Per rule set, in the order of `Config::rules`.
    rule_hits: Vec<u64>,
}

/// What became of a client's message.
enum Step<'a> {
    /// The answer is in `Server::out`.
    Answered(Source),
    /// To the upstream group of the route.
    Forward(Box<Query<'a>>, Route),
    Dropped,
}

/// Message IDs an outsider cannot predict.
#[derive(Default)]
pub struct Ids {
    state: RandomState,
    counter: u64,
}

impl Ids {
    pub fn next(&mut self) -> u16 {
        self.counter = self.counter.wrapping_add(1);
        let mut hasher = self.state.build_hasher();
        hasher.write_u64(self.counter);
        hasher.finish() as u16
    }
}

/// A cached answer to ask for anew.
struct Refresh {
    key: Box<[u8]>,
    question: Box<[u8]>,
    do_bit: bool,
    cd: bool,
    route: Route,
}

struct Server {
    poll: Poll,
    host: Host,
    config: Config,
    cache: Cache,
    views: Views,
    exits: Option<Box<Exits>>,
    listeners: Vec<Listener>,
    udp: HashMap<usize, UdpSocket>,
    tcp: HashMap<usize, TcpListener>,
    clients: HashMap<usize, Client>,
    exchanges: HashMap<usize, Exchange>,
    queries: HashMap<u64, Pending>,
    inflight: HashMap<Box<[u8]>, u64>,
    timers: BinaryHeap<Reverse<Timer>>,
    /// Sockets with something left after their turn.
    backlog: Vec<usize>,
    last_token: usize,
    last_query: u64,
    last_timer: u64,
    ids: Ids,
    links: Links,
    log: QueryLog,
    /// Found due while answering, started once the answers are out.
    refreshes: Vec<Refresh>,
    /// How many queries under way are such.
    refreshing: usize,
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
pub fn connect_tcp(server: SocketAddr, interface: &str) -> io::Result<TcpStream> {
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

pub fn open_udp_exchange(registry: &Registry, token: usize, server: SocketAddr, interface: &str, query: &[u8]) -> io::Result<UdpSocket> {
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
            views: Views::default(),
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
            ids: Ids::default(),
            links: Links::default(),
            log: QueryLog::default(),
            refreshes: Vec::new(),
            refreshing: 0,
            out: Vec::with_capacity(QUERY_BUFFER),
            stats: Stats { groups: vec![Vec::new()], ..Stats::default() },
            started: Instant::now(),
            last_block: 0,
        }
    }

    fn run(mut self, inbox: Inbox<Control>) {
        let mut events = Events::with_capacity(256);
        while !inbox.stopping() {
            let timeout = self.timeout(Instant::now());
            if let Err(err) = self.poll.poll(&mut events, timeout) {
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                self.host.error(&format!("dns service: poll failed: {err}"));
                return;
            }
            let now = Instant::now();
            for token in std::mem::take(&mut self.backlog) {
                self.ready(token, now);
            }
            for event in events.iter().filter(|event| event.token() != WAKE) {
                self.ready(event.token().0, now);
            }
            self.take_secure(now);
            while let Some(control) = inbox.try_recv() {
                self.control(control, Instant::now());
            }
            self.start_refreshes(now);
            let now = Instant::now();
            self.fire_timers(now);
            self.take_secure(now);
        }
    }

    /// How long the loop may sleep: until the next timer of something that is
    /// still there.
    fn timeout(&mut self, now: Instant) -> Option<Duration> {
        if !self.backlog.is_empty() {
            return Some(Duration::ZERO);
        }
        while let Some(Reverse(timer)) = self.timers.peek() {
            let live = match timer.kind {
                TimerKind::Deadline(query) | TimerKind::NextServer(query) => self.queries.contains_key(&query),
                TimerKind::ClientIdle(client) => self.clients.contains_key(&client),
                TimerKind::Link(_) => true,
            };
            if live {
                return Some(timer.at.saturating_duration_since(now));
            }
            self.timers.pop();
        }
        None
    }

    fn ready(&mut self, token: usize, now: Instant) {
        match token % KINDS {
            KIND_UDP => self.udp_ready(token, now),
            KIND_TCP => self.accept(token, now),
            KIND_CLIENT => self.client_ready(token, now),
            KIND_LINK => self.links.ready(self.poll.registry(), token, now),
            KIND_NAME => self.links.name_ready(self.poll.registry(), token, now),
            _ => self.exchange_ready(token, now),
        }
    }

    /// The socket gets another turn once the others had theirs. It says only
    /// once that there is something to read.
    fn again(&mut self, token: usize) {
        if !self.backlog.contains(&token) {
            self.backlog.push(token);
        }
    }

    fn token(&mut self, kind: usize) -> usize {
        self.last_token += 1;
        (self.last_token * KINDS) | kind
    }

    fn timer(&mut self, at: Instant, kind: TimerKind) {
        self.last_timer += 1;
        self.timers.push(Reverse(Timer { at, sequence: self.last_timer, kind }));
    }

    // ---- control ----------------------------------------------------

    fn control(&mut self, control: Control, now: Instant) {
        match control {
            Control::Configure(config, reply) => reply.send(self.configure(*config, now)),
            Control::Follow { configured, groups, follow, reply } => reply.send(self.follow(configured, groups, follow, now)),
            Control::Stats(reply) => reply.send(self.stats_json(now)),
            Control::Flush(reply) => reply.send(self.cache.clear()),
            Control::Log(wanted, reply) => reply.send(self.log.page(&wanted)),
            Control::ClearLog(reply) => reply.send(self.log.clear()),
            Control::Exits(exits, reply) => {
                self.set_exits(exits, now);
                reply.send(())
            }
            Control::Lookup(question, client, reply) => self.lookup(&question, client, reply, now),
            #[cfg(test)]
            Control::Panic => panic!("told to panic"),
            #[cfg(test)]
            Control::Hold(until) => drop(until.recv()),
        }
    }

    fn configure(&mut self, config: Config, now: Instant) -> Vec<ListenStatus> {
        let groups_changed = config.groups != self.config.groups;
        if groups_changed {
            // A query under way holds places in its group's server list:
            // those of groups that changed end.
            let (old, new) = (&self.config.groups, &config.groups);
            let same: Vec<bool> = (0..old.len().max(new.len())).map(|group| old.get(group) == new.get(group)).collect();
            let changed = |group: usize| !same.get(group).copied().unwrap_or(false);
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
                    _ => group.upstream.servers.iter().map(ServerStats::new).collect(),
                })
                .collect();
            self.links.configure(self.poll.registry(), &config, changed);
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
            self.refreshes.clear();
        }
        self.cache.set_capacity(config.cache_entries);
        self.cache.set_refresh(config.stale_seconds, config.prefetch);
        self.log.configure(config.query_log, config.rules.sets.iter().map(|set| set.key.as_str()), config.groups.iter().map(|group| group.key.as_str()));
        self.listen_on(&config.listen);
        // Who is still connected on an interface no longer listened on would
        // get the answers of a client without one.
        let left: Vec<usize> = self.clients.iter().filter(|(_, client)| !config.listen.iter().any(|listen| listen.ifindex == client.interface)).map(|(token, _)| *token).collect();
        for token in left {
            self.close_client(token);
        }
        if groups_changed || rules_changed || config.follow != self.config.follow || config.listen != self.config.listen {
            self.views.configure(&config.rules, &config.follow);
        }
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

    /// Replaces whom to follow, and the groups after the `configured` ones.
    /// False, and without effect, on a configuration with another number of
    /// those than it was made for.
    fn follow(&mut self, configured: usize, groups: Vec<Group>, follow: Follow, now: Instant) -> bool {
        if configured != self.config.groups.iter().filter(|group| !is_exit(group)).count() {
            return false;
        }
        let mut config = self.config.clone();
        config.groups.truncate(configured);
        config.groups.extend(groups);
        config.follow = follow;
        self.configure(config, now);
        true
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
            listeners.push(match current.iter().position(|listener| listener.listen == *listen) {
                Some(at) => current.swap_remove(at),
                None => Listener { listen: listen.clone(), udp: None, tcp: None, error: String::new() },
            });
        }
        // First, so that their addresses can be had again.
        for listener in current {
            if let Some(mut socket) = listener.udp.and_then(|(token, _)| self.udp.remove(&token)) {
                let _ = self.poll.registry().deregister(&mut socket);
            }
            if let Some(mut socket) = listener.tcp.and_then(|(token, _)| self.tcp.remove(&token)) {
                let _ = self.poll.registry().deregister(&mut socket);
            }
        }
        for listener in &mut listeners {
            self.open(listener);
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

    fn lookup(&mut self, question: &[u8], client: Option<(u32, IpAddr)>, reply: Reply<Lookup>, now: Instant) {
        let mut message = Vec::with_capacity(question.len() + 24);
        wire::upstream_query(&mut message, 0, question, false, false);
        let view = client.map_or(View::default(), |(interface, address)| self.view(interface, address, now));
        match self.answer_locally(&message, view, None, false, now) {
            Step::Answered(source) => {
                let cached = wire::parse_query(&message).ok().filter(|_| matches!(source, Source::Cache | Source::Stale)).and_then(|mut query| {
                    query.key.set_view(view);
                    let answer = self.cache.get(query.key.as_bytes(), now)?.answer;
                    Some((answer.route.group, answer.through_exit.then(|| answer.addresses())))
                });
                let group = cached.as_ref().and_then(|(group, _)| self.config.groups.get(*group as usize)).map(|group| group.key.clone());
                let exit = cached.and_then(|(_, addresses)| addresses).map(|addresses| self.lookup_exit(&addresses));
                let rule = (source == Source::Blocked).then(|| self.config.rules.sets.get(self.last_block).map(|set| set.key.clone())).flatten();
                reply.send(Lookup { source, server: None, rule, group, exit, message: self.out.clone(), elapsed: Duration::ZERO })
            }
            Step::Dropped => reply.send(Lookup { source: Source::Failed, server: None, rule: None, group: None, exit: None, message: Vec::new(), elapsed: Duration::ZERO }),
            Step::Forward(query, route) => {
                let waiter = Waiter::new(&query, Origin::Lookup { reply }, now);
                if let Some(Waiter { origin: Origin::Lookup { reply }, .. }) = self.forward(&query, route, waiter, now) {
                    let group = self.config.groups.get(route.group as usize).map(|group| group.key.clone());
                    reply.send(Lookup { source: Source::Failed, server: None, rule: None, group, exit: None, message: self.out.clone(), elapsed: Duration::ZERO });
                }
            }
        }
    }

    fn lookup_exit(&self, addresses: &[IpAddr]) -> LookupExit {
        let held = self.exits.as_ref().map_or(0, |exits| addresses.iter().filter(|address| exits.holds(address)).count());
        LookupExit { addresses: addresses.len(), held, error: self.exits.as_ref().map(|exits| exits.error.clone()).unwrap_or_default() }
    }

    fn stats_json(&self, now: Instant) -> Value {
        let servers_json = |servers: &[ServerStats]| -> Vec<Value> {
            servers
                .iter()
                .map(|server| {
                    json!({
                    "server": &*server.name,
                    "sent": server.sent,
                    "answered": server.answered,
                    "failed": server.failed,
                    "timeouts": server.timeouts,
                    "average_ms": server.total_micros.checked_div(server.answered).map_or(0.0, |avg| avg as f64 / 1000.0),
                    "last_ms": server.last_micros as f64 / 1000.0,
                    "demoted": server.demoted(now),
                    "error": server.error,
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
            "stale": self.stats.stale,
            "refreshes": self.stats.refreshes,
            "connections": self.links.len(),
            "inflight": self.queries.len(),
            "clients": self.clients.len(),
            "neighbours_error": self.views.error(),
            "cache": {"entries": self.cache.len(), "capacity": self.cache.capacity(), "evictions": self.cache.evictions()},
            // The default group's servers, as before there were groups.
            "upstreams": self.stats.groups.first().map(|servers| servers_json(servers)).unwrap_or_default(),
            "groups": groups,
            "rules": rules,
        })
    }

    // ---- clients ----------------------------------------------------

    /// What the client at `address` on this interface gets.
    fn view(&mut self, interface: u32, address: IpAddr, now: Instant) -> View {
        let config = &self.config;
        #[cfg(not(test))]
        let read = clients::neighbours;
        #[cfg(test)]
        let read = |listen: &[Listen]| if config.test_neighbours.is_empty() { clients::neighbours(listen) } else { Ok(config.test_neighbours.clone()) };
        let view = self.views.of(&config.rules, &config.follow, &config.listen, (interface, address), now, &read);
        if let Some(trouble) = self.views.trouble.take() {
            self.host.warn(&format!("the neighbour table cannot be read, so clients are not known by their MAC address: {trouble}"));
        }
        view
    }

    /// The index of the interface a listening socket is on.
    fn interface_of(&self, token: usize) -> u32 {
        let has = |socket: &Option<(usize, SocketAddr)>| socket.is_some_and(|(open, _)| open == token);
        self.listeners.iter().find(|listener| has(&listener.udp) || has(&listener.tcp)).map_or(0, |listener| listener.listen.ifindex)
    }

    /// Answers `message` from the local names or the cache into `out`, or
    /// says that it has to be forwarded. `udp` answers are cut down to
    /// what the client takes in one datagram. Without a `client` the query
    /// is not logged.
    fn answer_locally<'a>(&mut self, message: &'a [u8], view: View, client: Option<IpAddr>, udp: bool, now: Instant) -> Step<'a> {
        self.stats.queries += 1;
        let query = match wire::parse_query(message) {
            Ok(mut query) => {
                query.key.set_view(view);
                query
            }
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
        let (mut route, mut exit) = (Route { group: view.group, ..Route::default() }, None);
        let source = if let Some(local) = (query.qclass == wire::CLASS_IN).then(|| self.config.hosts.answer(query.key.name(), query.qtype)).flatten() {
            wire::local_reply(&mut self.out, &asker, self.config.local_ttl, &local);
            self.stats.local += 1;
            Source::Hosts
        } else if let Some(Hit { answer, age, stale, refresh }) = self.cache.get(query.key.as_bytes(), now) {
            answer.render(&mut self.out, &asker, age);
            self.stats.cache_hits += 1;
            route = answer.route;
            // One batch of queries may find more due than can start, all of an
            // exit that went silent: each group has places of its own here.
            if refresh && self.refreshes.iter().filter(|due| due.route.group == route.group).count() < MAX_REFRESHES {
                self.refreshes.push(Refresh { key: query.key.as_bytes().into(), question: query.question.into(), do_bit: asker.do_bit(), cd: query.flags & FLAG_CD != 0, route });
            }
            if answer.through_exit && (stale || self.log.on() && client.is_some()) {
                let addresses = answer.addresses();
                if let Some(exits) = self.exits.as_mut().filter(|_| stale) {
                    // The address may be gone from the table by now.
                    exits.hold(&addresses, 0, self.host.monotonic_ns());
                }
                exit = Some((addresses.len(), self.exits.as_ref().map_or(0, |exits| addresses.iter().filter(|address| exits.holds(address)).count())));
            }
            self.stats.stale += stale as u64;
            if stale { Source::Stale } else { Source::Cache }
        } else {
            self.stats.cache_misses += 1;
            let mut blocked = false;
            // Rules are read only after a miss: a hit costs no more than
            // without them, and the cache is emptied when they change.
            if query.qclass == wire::CLASS_IN && !self.config.rules.is_empty() {
                let decision = self.config.rules.decide(query.key.name(), view);
                if let Some(allow) = decision.allow {
                    self.stats.rule_hits[allow] += 1;
                    route.rule = allow as u16;
                }
                if let Some(forward) = decision.forward {
                    self.stats.rule_hits[forward] += 1;
                    route = Route { group: self.config.rules.sets[forward].group as u16, rule: forward as u16 };
                }
                if let Some(block) = decision.block {
                    self.stats.rule_hits[block] += 1;
                    self.stats.blocked += 1;
                    self.last_block = block;
                    route.rule = block as u16;
                    wire::blocked_reply(&mut self.out, &asker, query.qtype, self.config.block_response);
                    blocked = true;
                }
            }
            if !blocked {
                return Step::Forward(Box::new(query), route);
            }
            Source::Blocked
        };
        if let Some(client) = client {
            let rcode = self.out[3] & 0x0f;
            self.log.add(Seen { client, name: query.key.name(), qtype: query.qtype, rcode, source, route, server: None, micros: 0, exit });
        }
        if udp && self.out.len() > asker.udp_limit() {
            wire::empty_reply(&mut self.out, &asker, FLAG_TC, RCODE_NOERROR);
        }
        Step::Answered(source)
    }

    fn udp_ready(&mut self, token: usize, now: Instant) {
        let Some(socket) = self.udp.remove(&token) else {
            return;
        };
        let interface = self.interface_of(token);
        let mut buffer = [0u8; QUERY_BUFFER];
        let (mut taken, mut errors) = (0, 0);
        loop {
            if taken == UDP_BATCH {
                self.again(token);
                break;
            }
            match socket.recv_from(&mut buffer) {
                Ok((len, peer)) => {
                    taken += 1;
                    self.stats.udp += 1;
                    let view = self.view(interface, peer.ip(), now);
                    let answered = match self.answer_locally(&buffer[..len], view, Some(peer.ip()), true, now) {
                        Step::Answered(_) => true,
                        Step::Dropped => false,
                        Step::Forward(query, route) => {
                            let waiter = Waiter::new(&query, Origin::Udp { listener: token, peer }, now);
                            self.forward(&query, route, waiter, now).is_some()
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
        let interface = self.interface_of(token);
        for _ in 0..ACCEPT_BATCH {
            let accepted = match self.tcp.get(&token) {
                Some(listener) => listener.accept(),
                None => return,
            };
            match accepted {
                Ok((mut stream, peer)) => {
                    if self.clients.len() >= MAX_CLIENTS && !self.make_room(peer.ip()) {
                        self.stats.dropped += 1;
                        continue;
                    }
                    let client = self.token(KIND_CLIENT);
                    if self.poll.registry().register(&mut stream, Token(client), Interest::READABLE).is_err() {
                        continue;
                    }
                    self.clients.insert(client, Client { stream, interface, peer: peer.ip(), input: Vec::new(), output: Vec::new(), sent: 0, active: now, writing: false, unread: false, ended: false });
                    self.timer(now + CLIENT_IDLE, TimerKind::ClientIdle(client));
                    // The first query may have arrived with the connection.
                    self.client_ready(client, now);
                }
                // The client gave up before its turn; those behind it did not.
                Err(err) if matches!(err.kind(), ErrorKind::Interrupted | ErrorKind::ConnectionAborted) => continue,
                Err(_) => return,
            }
        }
        self.again(token);
    }

    /// Closes a connection for one more from `peer`, when all are taken: the
    /// one that was idle for longest of the address that has the most, if
    /// it has more than `peer` would.
    fn make_room(&mut self, peer: IpAddr) -> bool {
        let mut connections: HashMap<IpAddr, usize> = HashMap::new();
        for client in self.clients.values() {
            *connections.entry(client.peer).or_default() += 1;
        }
        let own = connections.get(&peer).copied().unwrap_or(0);
        let Some((most, _)) = connections.into_iter().filter(|(_, count)| *count > own + 1).max_by_key(|(_, count)| *count) else {
            return false;
        };
        let idle = self.clients.iter().filter(|(_, client)| client.peer == most).min_by_key(|(_, client)| client.active);
        let Some(token) = idle.map(|(token, _)| *token) else { return false };
        self.close_client(token);
        true
    }

    fn client_ready(&mut self, token: usize, now: Instant) {
        let Some(mut client) = self.clients.remove(&token) else {
            return;
        };
        let open = self.client_read(&mut client, token, now) && client.flush(self.poll.registry(), token);
        if open && (!client.ended || client.unsent() > 0 || self.awaited(token)) {
            self.clients.insert(token, client);
            self.client_again(token);
        } else {
            let _ = self.poll.registry().deregister(&mut client.stream);
        }
    }

    /// Whether an answer from upstream is still to come for a client.
    fn awaited(&self, token: usize) -> bool {
        self.queries.values().flat_map(|pending| &pending.waiters).any(|waiter| matches!(waiter.origin, Origin::Tcp { client, .. } if client == token))
    }

    /// Another turn for a client with something left to read. While answers
    /// wait to be written, its socket says when that goes on.
    fn client_again(&mut self, token: usize) {
        if self.clients.get(&token).is_some_and(|client| client.unread && !client.writing) {
            self.again(token);
        }
    }

    /// Answers every whole query in what the client sent, as much of it as
    /// one turn takes. False when the connection must be closed.
    fn client_read(&mut self, client: &mut Client, token: usize, now: Instant) -> bool {
        let mut chunk = [0u8; QUERY_BUFFER];
        let mut taken = 0;
        client.unread = true;
        loop {
            let mut at = 0;
            while client.unsent() < CLIENT_OUTPUT_HIGH {
                let Some(header) = client.input.get(at..at + 2) else {
                    break;
                };
                let len = u16::from_be_bytes([header[0], header[1]]) as usize;
                if len < HEADER_LEN {
                    return false;
                }
                let Some(message) = client.input.get(at + 2..at + 2 + len) else {
                    break;
                };
                self.stats.tcp += 1;
                // A part of a message is no sign of life: it could go on
                // coming for days.
                client.active = now;
                let view = self.view(client.interface, client.peer, now);
                let answered = match self.answer_locally(message, view, Some(client.peer), false, now) {
                    Step::Answered(_) => true,
                    Step::Dropped => false,
                    Step::Forward(query, route) => {
                        let waiter = Waiter::new(&query, Origin::Tcp { client: token, peer: client.peer }, now);
                        self.forward(&query, route, waiter, now).is_some()
                    }
                };
                if answered && !push_frame(&mut client.output, &self.out) {
                    return false;
                }
                at += 2 + len;
            }
            client.input.drain(..at);
            if taken == CLIENT_BATCH || client.unsent() >= CLIENT_OUTPUT_HIGH {
                return true;
            }
            match client.stream.read(&mut chunk) {
                Ok(0) => {
                    (client.unread, client.ended) = (false, true);
                    return true;
                }
                Ok(len) => {
                    client.input.extend_from_slice(&chunk[..len]);
                    taken += 1;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    client.unread = false;
                    return true;
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
    }

    /// Queues `out` on a client's connection and writes what it takes.
    fn client_send(&mut self, token: usize) {
        let Some(client) = self.clients.get_mut(&token) else {
            return;
        };
        if !push_frame(&mut client.output, &self.out) || !client.flush(self.poll.registry(), token) {
            self.close_client(token);
        } else if client.ended && !client.writing {
            // Its next turn closes it, unless another answer is to come.
            self.again(token);
        }
        self.client_again(token);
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
    fn forward(&mut self, query: &Query, route: Route, waiter: Waiter, now: Instant) -> Option<Waiter> {
        let refused = if let Some(pending) = self.inflight.get(query.key.as_bytes()).and_then(|id| self.queries.get_mut(id)) {
            self.stats.coalesced += 1;
            if pending.waiters.is_empty() {
                // It was a refresh; now someone waits.
                self.refreshing = self.refreshing.saturating_sub(1);
            }
            let known = pending.waiters.iter().any(|known| known.repeats(&waiter));
            let full = !known && pending.waiters.len() >= MAX_WAITERS;
            let refused = if known {
                None
            } else if full {
                Some(waiter)
            } else {
                pending.waiters.push(waiter);
                None
            };
            // The first send may have been lost: a client that asks again
            // gets the question put upstream again.
            if !full && now.saturating_duration_since(pending.last_sent) >= RESEND_AFTER {
                pending.last_sent = now;
                for token in &pending.exchanges {
                    if let Some(Exchange { id, link: Link::Udp(socket), .. }) = self.exchanges.get(token) {
                        wire::upstream_query(&mut self.out, *id, &pending.question, pending.do_bit, pending.cd);
                        let _ = socket.send(&self.out);
                    }
                }
            }
            refused?
        } else {
            let do_bit = query.edns.is_some_and(|edns| edns.do_bit);
            match self.start_query(query.key.as_bytes(), query.question, do_bit, query.flags & FLAG_CD != 0, route, waiter.origin.client(), now) {
                Some(pending) => {
                    pending.waiters.push(waiter);
                    return None;
                }
                None => {
                    self.stats.failed += 1;
                    waiter
                }
            }
        };
        wire::empty_reply(&mut self.out, &refused.asker(), 0, RCODE_SERVFAIL);
        self.log_waiter(&refused, query.key.name(), RCODE_SERVFAIL, Source::Failed, route, None, None, now);
        Some(refused)
    }

    /// Whether `group` may have one more of what there is `limit` of; `taken`
    /// has the group of each that is in use. An exit that swallows what it is
    /// sent keeps all it gets until the deadline, so the groups of the exits
    /// share one half, and what they use does not count for the others. Where
    /// there are several, none gets more than half of that half.
    fn has_room(&self, group: usize, limit: usize, taken: impl Iterator<Item = usize>) -> bool {
        let groups = &self.config.groups;
        let of_exit = |group: usize| groups.get(group).is_some_and(is_exit);
        if !of_exit(group) {
            return taken.filter(|other| !of_exit(*other)).count() < limit;
        }
        let (mut all, mut own) = (0, 0);
        for other in taken.filter(|other| of_exit(*other)) {
            all += 1;
            own += usize::from(other == group);
        }
        let several = groups.iter().filter(|group| is_exit(group) && !group.upstream.servers.is_empty()).count() > 1;
        all < limit / 2 && (!several || own < limit / 4)
    }

    /// The queries under way that `client` started.
    fn queries_of(&self, client: IpAddr) -> impl Iterator<Item = &Pending> {
        self.queries.values().filter(move |pending| pending.client == Some(client))
    }

    /// Whether the client of a query, which is not among those under way
    /// just now, has all the exchanges that are its share.
    fn over_share(&self, pending: &Pending) -> bool {
        let Some(client) = pending.client else { return false };
        let others: usize = self.queries_of(client).map(|other| other.exchanges.len()).sum();
        others + pending.exchanges.len() >= CLIENT_EXCHANGES
    }

    fn may_exchange(&self, group: usize) -> bool {
        self.exchanges.len() < MAX_EXCHANGES && self.has_room(group, MAX_EXCHANGES, self.exchanges.values().map(|exchange| exchange.group))
    }

    /// Puts a question upstream, with nobody waiting for it yet.
    #[allow(clippy::too_many_arguments)]
    fn start_query(&mut self, key: &[u8], question: &[u8], do_bit: bool, cd: bool, route: Route, client: Option<IpAddr>, now: Instant) -> Option<&mut Pending> {
        // Not the default group in its place: a client whose group is not
        // known ([`clients::UNDECIDED`]) may be one that must not use it.
        let group = route.group as usize;
        if self.queries.len() >= MAX_INFLIGHT || !self.has_room(group, MAX_INFLIGHT, self.queries.values().map(|pending| pending.group)) {
            return None;
        }
        if client.is_some_and(|client| self.queries_of(client).count() >= CLIENT_INFLIGHT) {
            return None;
        }
        let servers = self.config.groups.get(group)?.upstream.servers.len();
        let mut pending = Pending {
            key: key.into(),
            client,
            group,
            rule: route.rule,
            question: question.into(),
            do_bit,
            cd,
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
        match self.config.groups[group].upstream.strategy {
            Strategy::Race if !self.over_share(&pending) => {
                for server in 0..servers {
                    self.start_exchange(&mut pending, id, server, now);
                }
                pending.next_server = pending.order.len();
            }
            _ => {
                self.start_next_server(&mut pending, id, now);
            }
        }
        if pending.exchanges.is_empty() {
            return None;
        }
        self.stats.forwarded += 1;
        self.inflight.insert(pending.key.clone(), id);
        self.timer(now + self.config.query_deadline, TimerKind::Deadline(id));
        Some(self.queries.entry(id).or_insert(pending))
    }

    /// Asks for the cached answers that were found due.
    fn start_refreshes(&mut self, now: Instant) {
        for Refresh { key, question, do_bit, cd, route } in std::mem::take(&mut self.refreshes) {
            let group = route.group as usize;
            let refreshing = self.queries.values().filter(|pending| pending.waiters.is_empty()).map(|pending| pending.group);
            // An exit with all its places taken leaves the others theirs:
            // start_query sees to what they have together.
            let exit = self.config.groups.get(group).is_some_and(is_exit);
            let queries = self.queries.values().map(|pending| pending.group).filter(|other| !exit || *other == group);
            let room = self.refreshing < MAX_REFRESHES && self.has_room(group, MAX_REFRESHES, refreshing) && self.has_room(group, MAX_INFLIGHT / 2, queries);
            if room && !self.inflight.contains_key(&key) && self.start_query(&key, &question, do_bit, cd, route, None, now).is_some() {
                self.refreshing += 1;
                self.stats.refreshes += 1;
            }
        }
    }

    fn start_exchange(&mut self, pending: &mut Pending, query: u64, server: usize, now: Instant) -> bool {
        match self.config.groups[pending.group].upstream.servers[server] {
            config::Server::Plain(_) => self.start_udp_exchange(pending, query, server, now),
            config::Server::Secure(_) => self.start_secure_exchange(pending, query, server, now),
        }
    }

    fn start_secure_exchange(&mut self, pending: &mut Pending, query: u64, server: usize, now: Instant) -> bool {
        if !self.may_exchange(pending.group) {
            return false;
        }
        let group = pending.group;
        let token = self.token(KIND_UPSTREAM);
        wire::upstream_query(&mut self.out, 0, &pending.question, pending.do_bit, pending.cd);
        let asked = self.links.ask(self.poll.registry(), (group, server), token, &self.out, now);
        self.arm_links();
        let stats = &mut self.stats.groups[group][server];
        stats.sent += 1;
        match asked {
            Ok(()) => {
                self.exchanges.insert(token, Exchange { query, group, server, id: 0, sent: now, link: Link::Secure });
                pending.exchanges.push(token);
                true
            }
            Err(error) => {
                stats.failed += 1;
                stats.error = error;
                false
            }
        }
    }

    /// Sets the timers of the links, and gives those another turn that have
    /// something left to read.
    fn arm_links(&mut self) {
        for (at, link) in std::mem::take(&mut self.links.timers) {
            self.timer(at, TimerKind::Link(link));
        }
        for link in std::mem::take(&mut self.links.again) {
            self.again(link);
        }
    }

    /// Takes what came of questions put to servers over TLS.
    fn take_secure(&mut self, now: Instant) {
        self.arm_links();
        while let Some((token, result)) = self.links.done.pop() {
            let Some(exchange) = self.exchanges.remove(&token) else { continue };
            let verdict = match result {
                Ok(message) => match self.judge(&message, exchange.query, 0) {
                    Verdict::Wait | Verdict::Truncated => Err("the server sent something that is not the answer".to_string()),
                    verdict => Ok(verdict),
                },
                Err(error) => Err(error),
            };
            if let Some(stats) = self.stats.groups.get_mut(exchange.group).and_then(|servers| servers.get_mut(exchange.server)) {
                stats.error = verdict.as_ref().err().cloned().unwrap_or_default();
            }
            self.conclude(token, exchange, verdict.unwrap_or(Verdict::Failure(None)), now);
        }
    }

    fn start_udp_exchange(&mut self, pending: &mut Pending, query: u64, server: usize, now: Instant) -> bool {
        if !self.may_exchange(pending.group) {
            return false;
        }
        let group = pending.group;
        let upstream = &self.config.groups[group].upstream;
        let config::Server::Plain(address) = upstream.servers[server] else { return false };
        let interface = upstream.interface.clone();
        let token = self.token(KIND_UPSTREAM);
        let id = self.ids.next();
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
        if !self.may_exchange(pending.group) {
            return false;
        }
        let token = self.token(KIND_UPSTREAM);
        let id = self.ids.next();
        wire::upstream_query(&mut self.out, id, &pending.question, pending.do_bit, pending.cd);
        let mut output = Vec::with_capacity(self.out.len() + 2);
        push_frame(&mut output, &self.out);
        self.stats.tcp_retries += 1;
        let group = pending.group;
        let upstream = &self.config.groups[group].upstream;
        let config::Server::Plain(address) = upstream.servers[server] else { return false };
        let connected = connect_tcp(address, &upstream.interface).and_then(|mut stream| {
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
    /// for the one after it. The query does not wait for those before it any
    /// more when its client has its share.
    fn start_next_server(&mut self, pending: &mut Pending, query: u64, now: Instant) -> bool {
        let servers = pending.order.len();
        while pending.next_server < servers {
            let server = pending.order.get(pending.next_server);
            pending.next_server += 1;
            if self.start_exchange(pending, query, server, now) {
                pending.last_sent = now;
                pending.waiting = pending.exchanges.last().copied();
                if self.over_share(pending) {
                    let before = pending.exchanges.len() - 1;
                    self.close_exchanges(pending.exchanges.drain(..before));
                }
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

    fn close_exchange(&mut self, token: usize, mut exchange: Exchange) {
        let registry = self.poll.registry();
        let _ = match &mut exchange.link {
            Link::Udp(socket) => registry.deregister(socket),
            Link::Tcp(tcp) => registry.deregister(&mut tcp.stream),
            Link::Secure => {
                self.links.forget(token);
                Ok(())
            }
        };
    }

    fn close_exchanges(&mut self, tokens: impl Iterator<Item = usize>) {
        for token in tokens {
            if let Some(exchange) = self.exchanges.remove(&token) {
                self.close_exchange(token, exchange);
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
        let (query, id) = (exchange.query, exchange.id);
        let verdict = match &mut exchange.link {
            Link::Udp(socket) => self.read_udp_exchange(socket, query, id),
            Link::Tcp(tcp) => self.drive_tcp_exchange(tcp, token, query, id),
            Link::Secure => Verdict::Wait,
        };
        if let Verdict::Wait = verdict {
            self.exchanges.insert(token, exchange);
            return;
        }
        self.conclude(token, exchange, verdict, now);
    }

    /// An exchange has ended: its query does too, or goes on with another.
    fn conclude(&mut self, token: usize, exchange: Exchange, verdict: Verdict, now: Instant) {
        let (query, group, server) = (exchange.query, exchange.group, exchange.server);
        let was_udp = matches!(exchange.link, Link::Udp(_));
        let took = now.saturating_duration_since(exchange.sent).as_micros() as u64;
        self.close_exchange(token, exchange);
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
        self.close_exchanges(pending.exchanges.drain(..));
        let mut limits = self.config.ttl;
        let through_exit = self.config.groups.get(pending.group).is_some_and(|group| group.upstream.through_exit);
        if through_exit {
            limits.max_ttl = limits.max_ttl.min(exits::MAX_TTL);
        }
        let mut answer = Answer::from_response(message, response, &limits);
        let name = self.stats.groups.get(pending.group).and_then(|servers| servers.get(server)).map(|server| server.name.clone());
        answer.through_exit = through_exit;
        answer.route = Route { group: pending.group as u16, rule: pending.rule };
        if let Some(exits) = self.exits.as_mut().filter(|_| answer.through_exit) {
            // Before anyone gets the answer and connects.
            exits.hold(&wire::addresses(message, response), answer.ttl(), self.host.monotonic_ns());
        }
        let key = std::mem::take(&mut pending.key);
        self.finish(&key, pending, Some(&answer), Source::Upstream, name, now);
        self.cache.insert(&key, answer, now);
    }

    /// No upstream answered: everyone waiting gets the last failure a
    /// server sent, or SERVFAIL.
    fn fail(&mut self, mut pending: Pending, now: Instant) {
        self.inflight.remove(&pending.key);
        self.close_exchanges(pending.exchanges.drain(..));
        self.stats.failed += 1;
        let answer = pending.failure.take().and_then(|message| wire::parse_response(&message).map(|response| Answer::from_response(&message, &response, &self.config.ttl)));
        let key = std::mem::take(&mut pending.key);
        self.finish(&key, pending, answer.as_ref(), Source::Failed, None, now);
    }

    #[allow(clippy::too_many_arguments)]
    fn log_waiter(&mut self, waiter: &Waiter, name: &[u8], rcode: u8, source: Source, route: Route, server: Option<Arc<str>>, exit: Option<(usize, usize)>, now: Instant) {
        if !self.log.on() {
            return;
        }
        let Some(client) = waiter.origin.client() else { return };
        let qtype = waiter.question.len().checked_sub(4).map_or(0, |at| u16::from_be_bytes([waiter.question[at], waiter.question[at + 1]]));
        let micros = now.saturating_duration_since(waiter.since).as_micros().min(u32::MAX as u128) as u32;
        self.log.add(Seen { client, name, qtype, rcode, source, route, server, micros, exit });
    }

    /// Everyone who waits gets the answer; `key` is the query's.
    fn finish(&mut self, key: &[u8], pending: Pending, answer: Option<&Answer>, source: Source, server: Option<Arc<str>>, now: Instant) {
        if pending.waiters.is_empty() {
            self.refreshing = self.refreshing.saturating_sub(1);
            return;
        }
        let group = self.config.groups.get(pending.group).map(|group| group.key.clone());
        let route = Route { group: pending.group as u16, rule: pending.rule };
        let name = key.get(..key.len().saturating_sub(KEY_TAIL)).unwrap_or_default();
        let exit = answer.filter(|answer| answer.through_exit).map(|answer| self.lookup_exit(&answer.addresses()));
        for waiter in pending.waiters {
            let asker = waiter.asker();
            match answer {
                Some(answer) => answer.render(&mut self.out, &asker, 0),
                None => wire::empty_reply(&mut self.out, &asker, 0, RCODE_SERVFAIL),
            }
            self.log_waiter(&waiter, name, self.out[3] & 0x0f, source, route, server.clone(), exit.as_ref().map(|exit| (exit.addresses, exit.held)), now);
            let asker = waiter.asker();
            match waiter.origin {
                Origin::Udp { listener, peer } => {
                    if self.out.len() > asker.udp_limit() {
                        wire::empty_reply(&mut self.out, &asker, FLAG_TC, RCODE_NOERROR);
                    }
                    let sent = self.udp.get(&listener).is_some_and(|socket| socket.send_to(&self.out, peer).is_ok());
                    if !sent {
                        self.stats.dropped += 1;
                    }
                }
                Origin::Tcp { client, .. } => self.client_send(client),
                Origin::Lookup { reply } => {
                    reply.send(Lookup {
                        source,
                        server: server.clone(),
                        rule: None,
                        group: group.clone(),
                        exit: exit.as_ref().map(|exit| LookupExit { error: exit.error.clone(), ..*exit }),
                        message: self.out.clone(),
                        elapsed: now.saturating_duration_since(waiter.since),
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
                TimerKind::Link(token) => self.links.check(self.poll.registry(), token, now),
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
