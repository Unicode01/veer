//! UPnP IGD service thread: one `mio::Poll` loop serving SSDP discovery
//! (239.255.255.250:1900) and per-LAN HTTP XML/SOAP endpoints.
//!
//! Host calls stay on the main dispatch thread; this thread only uses
//! `Host::log`, `Host::post` and `Host::monotonic_ns`. Whenever a SOAP
//! client adds or deletes a port mapping, the thread updates its in-memory
//! table immediately and posts `{"service":"upnp","event":"mappings_changed"}`
//! so the main instance syncs `forward_rule_plans` and persists leases.

use std::collections::{BTreeMap, HashMap};
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Registry, Token, Waker};
use socket2::{Domain, Protocol as SockProto, Socket, Type};

use veer_plugin::js;
use veer_plugin::service::{Inbox, Reply, ServiceThread};
use veer_plugin::{json, Error, Host, Result, Value};

use crate::config::{sanitize_description, Ipv4Cidr, Mapping, Protocol, Settings};
use crate::protocol::{
    advertise_targets, extract_xml_tag, format_http_response, format_msearch_response, format_notify_alive, format_notify_byebye,
    matching_targets, parse_http_request, parse_msearch, parse_soap_action, render_root_desc_xml, render_soap_fault, render_soap_response,
    render_wan_cfg_scpd_xml, render_wan_ip_scpd_xml, HttpParse, HttpRequest, ERR_ACTION_FAILED, ERR_CONFLICT_MAPPING, ERR_INVALID_ACTION,
    ERR_INVALID_ARGS, ERR_NO_SUCH_ENTRY, ERR_ONLY_WILDCARD_REMOTE, MAX_HTTP_REQUEST_BYTES, SSDP_MULTICAST_ADDR, SSDP_PORT, URN_WAN_CFG_V1,
    URN_WAN_IP_CONN_V1, URN_WAN_IP_CONN_V2,
};

const WAKE: Token = Token(usize::MAX);
const TOKEN_SSDP: Token = Token(1);
const TOKEN_HTTP_BASE: usize = 16;
const TOKEN_CLIENT_BASE: usize = 1024;
const MAX_CLIENTS: usize = 32;
/// Connections of one address: a device asks one thing at a time.
const MAX_CLIENTS_PER_PEER: usize = 8;
const CLIENT_IDLE: Duration = Duration::from_secs(5);
/// A connection carries one request, and ends this long after it began
/// however slowly that comes.
const CLIENT_LIFETIME: Duration = Duration::from_secs(15);
const UDP_BATCH: usize = 64;
/// Changes of the mappings are reported at once, up to this many of them;
/// after that one report each REPORT_EVERY stands for all that changed since.
/// Each makes the plugin store the mappings and apply the rules.
pub(crate) const REPORT_BURST: u32 = 10;
pub(crate) const REPORT_EVERY: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanEndpoint {
    pub interface: String,
    pub ip: Ipv4Addr,
    pub subnet: Ipv4Cidr,
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub settings: Settings,
    pub host_read_only: bool,
    pub udn: String,
    pub wan_ip: Option<Ipv4Addr>,
    pub wan_connected: bool,
    pub lan_endpoints: Vec<LanEndpoint>,
    /// Defaults to `SSDP_PORT` (1900). Tests may pass `Some(0)` to bind an ephemeral port
    /// or `None` to skip multicast binding.
    pub ssdp_port: Option<u16>,
    /// Defaults to `settings.http_port`. Tests may pass `0` for an ephemeral port.
    pub bind_http_port: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerStatus {
    pub interface: String,
    pub address: Option<SocketAddr>,
    pub listening: bool,
    pub error: String,
}

#[derive(Clone, Debug, Default)]
pub struct ServerStats {
    pub ssdp_searches: u64,
    pub ssdp_responses: u64,
    pub ssdp_notifies: u64,
    pub http_requests: u64,
    pub soap_requests: u64,
    pub mappings_added: u64,
    pub mappings_deleted: u64,
    pub mappings_rejected: u64,
    pub mappings_expired: u64,
}

impl ServerStats {
    pub fn to_json(&self) -> Value {
        json!({
            "ssdp_searches": self.ssdp_searches,
            "ssdp_responses": self.ssdp_responses,
            "ssdp_notifies": self.ssdp_notifies,
            "http_requests": self.http_requests,
            "soap_requests": self.soap_requests,
            "mappings_added": self.mappings_added,
            "mappings_deleted": self.mappings_deleted,
            "mappings_rejected": self.mappings_rejected,
            "mappings_expired": self.mappings_expired,
        })
    }
}

#[derive(Clone, Debug)]
pub struct ServerStatus {
    pub ssdp_bound: Option<SocketAddr>,
    pub ssdp_error: String,
    pub listeners: Vec<ListenerStatus>,
}

#[derive(Clone, Debug)]
pub struct ServerSnapshot {
    pub mappings: Vec<Mapping>,
    pub stats: ServerStats,
    pub status: ServerStatus,
}

pub enum Control {
    Configure(Box<ServerConfig>, Reply<ServerStatus>),
    SetHostReadOnly(bool, Reply<()>),
    SyncMappings(Vec<Mapping>, Reply<()>),
    Snapshot(Reply<ServerSnapshot>),
}

pub fn start(host: &Host) -> Result<ServiceThread<Control>> {
    let poll = Poll::new().map_err(|err| Error::msg(format!("upnp service: {err}")))?;
    let waker = Waker::new(poll.registry(), WAKE).map_err(|err| Error::msg(format!("upnp service: {err}")))?;
    let thread_host = host.clone();
    ServiceThread::spawn(
        "upnp",
        host,
        move || {
            let _ = waker.wake();
        },
        move |inbox| Server::new(poll, thread_host).run(inbox),
    )
}

struct BoundHttp {
    endpoint: LanEndpoint,
    listener: TcpListener,
    bound: SocketAddr,
    /// Connections may still wait: the last round ended for want of a place,
    /// and the poll tells of new ones only.
    waiting: bool,
}

/// When the main instance is told that mappings changed.
pub(crate) struct Reports {
    left: u32,
    counted: Instant,
    /// Something changed since the last report.
    pub(crate) due: bool,
}

impl Reports {
    pub(crate) fn new(now: Instant) -> Reports {
        Reports { left: REPORT_BURST, counted: now, due: false }
    }

    pub(crate) fn take(&mut self, now: Instant) -> bool {
        let earned = (now.duration_since(self.counted).as_millis() / REPORT_EVERY.as_millis()) as u32;
        if earned > 0 {
            self.left = self.left.saturating_add(earned).min(REPORT_BURST);
            self.counted += REPORT_EVERY * earned;
        }
        if !self.due || self.left == 0 {
            return false;
        }
        self.left -= 1;
        self.due = false;
        true
    }

    pub(crate) fn wait(&self, now: Instant) -> Option<Duration> {
        self.due.then(|| (self.counted + REPORT_EVERY).saturating_duration_since(now))
    }
}

struct ClientConn {
    stream: TcpStream,
    peer: SocketAddr,
    lan_endpoint: LanEndpoint,
    bound_port: u16,
    input: Vec<u8>,
    output: Vec<u8>,
    sent: usize,
    opened: Instant,
    active: Instant,
    writing: bool,
}

struct Server {
    poll: Poll,
    host: Host,
    started_at: Instant,
    config: Option<ServerConfig>,
    ssdp: Option<(UdpSocket, SocketAddr)>,
    /// Datagrams may still wait: the last round ended with UDP_BATCH.
    ssdp_waiting: bool,
    ssdp_error: String,
    http_listeners: HashMap<usize, BoundHttp>,
    listener_statuses: Vec<ListenerStatus>,
    clients: HashMap<usize, ClientConn>,
    next_client_id: usize,
    mappings: BTreeMap<(Protocol, u16), Mapping>,
    stats: ServerStats,
    last_notify: Option<Instant>,
    reports: Reports,
}

impl Server {
    fn new(poll: Poll, host: Host) -> Self {
        Server {
            poll,
            host,
            started_at: Instant::now(),
            config: None,
            ssdp: None,
            ssdp_waiting: false,
            ssdp_error: String::new(),
            http_listeners: HashMap::new(),
            listener_statuses: Vec::new(),
            clients: HashMap::new(),
            next_client_id: 0,
            mappings: BTreeMap::new(),
            stats: ServerStats::default(),
            last_notify: None,
            reports: Reports::new(Instant::now()),
        }
    }

    fn run(&mut self, inbox: Inbox<Control>) {
        let mut events = Events::with_capacity(64);
        while !inbox.stopping() {
            let timeout = self.next_poll_timeout();
            if let Err(err) = self.poll.poll(&mut events, timeout) {
                if err.kind() == ErrorKind::Interrupted {
                    continue;
                }
                self.host.error(&format!("upnp poll error: {err}"));
                break;
            }
            let now = Instant::now();
            for event in events.iter() {
                match event.token() {
                    WAKE => {}
                    TOKEN_SSDP => self.read_ssdp(),
                    Token(id) if (TOKEN_HTTP_BASE..TOKEN_CLIENT_BASE).contains(&id) => self.accept_http(id, now),
                    Token(id) if id >= TOKEN_CLIENT_BASE => self.drive_client(id, event.is_readable(), event.is_writable(), now),
                    _ => {}
                }
            }
            while let Some(ctrl) = inbox.try_recv() {
                match ctrl {
                    Control::Configure(cfg, reply) => {
                        let status = self.configure(*cfg);
                        reply.send(status);
                    }
                    Control::SetHostReadOnly(read_only, reply) => {
                        if let Some(cfg) = &mut self.config {
                            cfg.host_read_only = read_only;
                        }
                        reply.send(());
                    }
                    Control::SyncMappings(list, reply) => {
                        self.mappings.clear();
                        let now_ms = js::now_ms();
                        for m in list {
                            if !m.is_expired(now_ms) {
                                self.mappings.insert((m.protocol, m.external_port), m);
                            }
                        }
                        reply.send(());
                    }
                    Control::Snapshot(reply) => {
                        self.prune_expired(js::now_ms());
                        reply.send(ServerSnapshot {
                            mappings: self.mappings.values().cloned().collect(),
                            stats: self.stats.clone(),
                            status: self.current_status(),
                        });
                    }
                }
            }
            if self.ssdp_waiting {
                self.read_ssdp();
            }
            self.sweep_clients(Instant::now());
            self.accept_waiting(Instant::now());
            self.maybe_send_periodic_notify(Instant::now());
            self.report_changes(Instant::now());
        }
        self.send_ssdp_byebye();
    }

    fn next_poll_timeout(&self) -> Option<Duration> {
        if self.ssdp_waiting {
            return Some(Duration::ZERO);
        }
        let mut best: Option<Duration> = self.reports.wait(Instant::now());
        if !self.clients.is_empty() {
            let sweep = Duration::from_secs(1);
            best = Some(best.map_or(sweep, |b| b.min(sweep)));
        }
        if let Some(cfg) = &self.config {
            if self.ssdp.is_some() {
                let interval = Duration::from_secs(u64::from(cfg.settings.notify_interval_seconds));
                let rem = match self.last_notify {
                    None => Duration::from_millis(50),
                    Some(last) => interval.saturating_sub(last.elapsed()),
                };
                best = Some(best.map_or(rem, |b| b.min(rem)));
            }
        }
        best
    }

    fn current_status(&self) -> ServerStatus {
        ServerStatus {
            ssdp_bound: self.ssdp.as_ref().map(|(_, addr)| *addr),
            ssdp_error: self.ssdp_error.clone(),
            listeners: self.listener_statuses.clone(),
        }
    }

    fn configure(&mut self, cfg: ServerConfig) -> ServerStatus {
        self.teardown_sockets();
        self.listener_statuses.clear();
        self.ssdp_error.clear();

        // Bind per-LAN HTTP/SOAP listeners (never wildcard 0.0.0.0).
        for (idx, ep) in cfg.lan_endpoints.iter().enumerate() {
            let bind_addr = SocketAddr::V4(SocketAddrV4::new(ep.ip, cfg.bind_http_port));
            match bind_tcp_listener(bind_addr) {
                Ok((mut listener, bound)) => {
                    let token_id = TOKEN_HTTP_BASE + idx;
                    if let Err(err) = self.poll.registry().register(&mut listener, Token(token_id), Interest::READABLE) {
                        self.listener_statuses.push(ListenerStatus {
                            interface: ep.interface.clone(),
                            address: None,
                            listening: false,
                            error: format!("register tcp listener: {err}"),
                        });
                    } else {
                        self.http_listeners.insert(token_id, BoundHttp { endpoint: ep.clone(), listener, bound, waiting: false });
                        self.listener_statuses.push(ListenerStatus {
                            interface: ep.interface.clone(),
                            address: Some(bound),
                            listening: true,
                            error: String::new(),
                        });
                    }
                }
                Err(err) => {
                    self.listener_statuses.push(ListenerStatus {
                        interface: ep.interface.clone(),
                        address: None,
                        listening: false,
                        error: err.to_string(),
                    });
                }
            }
        }

        // Bind SSDP UDP multicast socket on configured port (default 1900).
        if let Some(ssdp_port) = cfg.ssdp_port {
            if !cfg.lan_endpoints.is_empty() {
                match bind_ssdp_socket(ssdp_port, &cfg.lan_endpoints) {
                    Ok((mut sock, bound)) => {
                        if let Err(err) = self.poll.registry().register(&mut sock, TOKEN_SSDP, Interest::READABLE) {
                            self.ssdp_error = format!("register ssdp socket: {err}");
                        } else {
                            self.ssdp = Some((sock, bound));
                        }
                    }
                    Err(err) => {
                        self.ssdp_error = err.to_string();
                    }
                }
            }
        }

        self.config = Some(cfg);
        self.last_notify = None;
        self.send_ssdp_alive();
        self.current_status()
    }

    fn teardown_sockets(&mut self) {
        self.send_ssdp_byebye();
        if let Some((mut sock, _)) = self.ssdp.take() {
            let _ = self.poll.registry().deregister(&mut sock);
        }
        for (_, mut bound) in self.http_listeners.drain() {
            let _ = self.poll.registry().deregister(&mut bound.listener);
        }
        for (_, mut client) in self.clients.drain() {
            let _ = self.poll.registry().deregister(&mut client.stream);
        }
    }

    fn lan_subnets(&self) -> Vec<Ipv4Cidr> {
        self.config.as_ref().map(|c| c.lan_endpoints.iter().map(|e| e.subnet).collect()).unwrap_or_default()
    }

    fn pick_http_location_for_peer(&self, peer_ip: Ipv4Addr) -> Option<String> {
        let matched = self
            .http_listeners
            .values()
            .find(|h| h.endpoint.subnet.contains(peer_ip))
            .or_else(|| self.http_listeners.values().next())?;
        Some(format!("http://{}:{}/rootDesc.xml", matched.bound.ip(), matched.bound.port()))
    }

    fn read_ssdp(&mut self) {
        let mut buf = [0u8; 2048];
        self.ssdp_waiting = false;
        for _ in 0..UDP_BATCH {
            let recv = match &self.ssdp {
                Some((sock, _)) => sock.recv_from(&mut buf),
                None => return,
            };
            let (n, peer) = match recv {
                Ok(pair) => pair,
                Err(err) if err.kind() == ErrorKind::WouldBlock => return,
                Err(_) => return,
            };
            let IpAddr::V4(peer_v4) = peer.ip() else {
                continue;
            };
            let Some(req) = parse_msearch(&buf[..n]) else {
                continue;
            };
            let Some(cfg) = &self.config else {
                continue;
            };
            let subnets = self.lan_subnets();
            if !peer_v4.is_loopback() && !cfg.settings.allows_client(peer_v4, &subnets) {
                continue;
            }
            self.stats.ssdp_searches += 1;
            let Some(location) = self.pick_http_location_for_peer(peer_v4) else {
                continue;
            };
            let targets = matching_targets(&req.st, &cfg.udn);
            let max_age = cfg.settings.notify_interval_seconds.saturating_mul(2);
            if let Some((sock, _)) = &self.ssdp {
                for (st, usn) in targets {
                    let msg = format_msearch_response(&location, &st, &usn, max_age);
                    if sock.send_to(msg.as_bytes(), peer).is_ok() {
                        self.stats.ssdp_responses += 1;
                    }
                }
            }
        }
        self.ssdp_waiting = true;
    }

    fn maybe_send_periodic_notify(&mut self, now: Instant) {
        let Some(cfg) = &self.config else {
            return;
        };
        let interval = Duration::from_secs(u64::from(cfg.settings.notify_interval_seconds));
        if self.last_notify.is_none_or(|last| now.duration_since(last) >= interval) {
            self.send_ssdp_alive();
        }
    }

    fn send_ssdp_alive(&mut self) {
        let Some(cfg) = &self.config else {
            return;
        };
        if cfg.ssdp_port != Some(SSDP_PORT) {
            // Skip multicast broadcast when running on non-standard test port.
            self.last_notify = Some(Instant::now());
            return;
        }
        let Some((sock, _)) = &self.ssdp else {
            return;
        };
        let Some(first) = self.http_listeners.values().next() else {
            return;
        };
        let location = format!("http://{}:{}/rootDesc.xml", first.bound.ip(), first.bound.port());
        let max_age = cfg.settings.notify_interval_seconds.saturating_mul(2);
        let dest = SocketAddr::V4(SocketAddrV4::new(SSDP_MULTICAST_ADDR, SSDP_PORT));
        for (nt, usn) in advertise_targets(&cfg.udn) {
            let packet = format_notify_alive(&location, &nt, &usn, max_age);
            if sock.send_to(packet.as_bytes(), dest).is_ok() {
                self.stats.ssdp_notifies += 1;
            }
        }
        self.last_notify = Some(Instant::now());
    }

    fn send_ssdp_byebye(&mut self) {
        let Some(cfg) = &self.config else {
            return;
        };
        if cfg.ssdp_port != Some(SSDP_PORT) {
            return;
        }
        let Some((sock, _)) = &self.ssdp else {
            return;
        };
        let dest = SocketAddr::V4(SocketAddrV4::new(SSDP_MULTICAST_ADDR, SSDP_PORT));
        for (nt, usn) in advertise_targets(&cfg.udn) {
            let packet = format_notify_byebye(&nt, &usn);
            let _ = sock.send_to(packet.as_bytes(), dest);
        }
    }

    /// The connections that found no place, now that others have ended.
    fn accept_waiting(&mut self, now: Instant) {
        let waiting: Vec<usize> = self.http_listeners.iter().filter(|(_, bound)| bound.waiting).map(|(id, _)| *id).collect();
        for id in waiting {
            self.accept_http(id, now);
        }
    }

    fn accept_http(&mut self, token_id: usize, now: Instant) {
        loop {
            let Some(bound) = self.http_listeners.get_mut(&token_id) else {
                return;
            };
            bound.waiting = self.clients.len() >= MAX_CLIENTS;
            if bound.waiting {
                return;
            }
            let (mut stream, peer) = match bound.listener.accept() {
                Ok(accepted) => accepted,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                // One that ended before it was accepted leaves the others.
                Err(err) if err.kind() == ErrorKind::ConnectionAborted => continue,
                Err(err) => {
                    bound.waiting = err.kind() != ErrorKind::WouldBlock;
                    return;
                }
            };
            let (endpoint, bound_port) = (bound.endpoint.clone(), bound.bound.port());
            if self.clients.values().filter(|client| client.peer.ip() == peer.ip()).count() >= MAX_CLIENTS_PER_PEER {
                continue;
            }
            let client_id = TOKEN_CLIENT_BASE + self.next_client_id;
            self.next_client_id = self.next_client_id.wrapping_add(1);
            if self.poll.registry().register(&mut stream, Token(client_id), Interest::READABLE).is_err() {
                continue;
            }
            self.clients.insert(
                client_id,
                ClientConn {
                    stream,
                    peer,
                    lan_endpoint: endpoint,
                    bound_port,
                    input: Vec::with_capacity(1024),
                    output: Vec::new(),
                    sent: 0,
                    opened: now,
                    active: now,
                    writing: false,
                },
            );
        }
    }

    fn drive_client(&mut self, client_id: usize, readable: bool, writable: bool, now: Instant) {
        let mut close = false;
        let mut parsed_req: Option<(HttpRequest, SocketAddr, LanEndpoint, u16)> = None;

        if readable {
            if let Some(client) = self.clients.get_mut(&client_id) {
                let mut tmp = [0u8; 2048];
                loop {
                    match client.stream.read(&mut tmp) {
                        Ok(0) => {
                            if client.output.is_empty() {
                                close = true;
                            }
                            break;
                        }
                        Ok(n) => {
                            client.active = now;
                            client.input.extend_from_slice(&tmp[..n]);
                            if client.input.len() > MAX_HTTP_REQUEST_BYTES {
                                client.output = format_http_response("413 Payload Too Large", "text/plain", "request too large");
                                break;
                            }
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                        Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => {
                            close = true;
                            break;
                        }
                    }
                }
                if !close && client.output.is_empty() {
                    match parse_http_request(&client.input) {
                        HttpParse::Complete(req) => {
                            parsed_req = Some((req, client.peer, client.lan_endpoint.clone(), client.bound_port));
                        }
                        HttpParse::Invalid => {
                            client.output = format_http_response("400 Bad Request", "text/plain", "invalid http request");
                        }
                        HttpParse::Incomplete => {}
                    }
                }
            }
        }

        if let Some((req, peer, endpoint, bound_port)) = parsed_req {
            let response = self.handle_http_request(&req, peer, &endpoint, bound_port);
            if let Some(client) = self.clients.get_mut(&client_id) {
                client.output = response;
                client.sent = 0;
            }
        }

        if !close && (writable || self.clients.get(&client_id).is_some_and(|c| !c.output.is_empty())) {
            if let Some(client) = self.clients.get_mut(&client_id) {
                if !flush_client(client, self.poll.registry(), client_id)
                    || (!client.output.is_empty() && client.sent >= client.output.len())
                {
                    close = true;
                }
            }
        }

        if close {
            if let Some(mut client) = self.clients.remove(&client_id) {
                let _ = self.poll.registry().deregister(&mut client.stream);
            }
        }
    }

    fn sweep_clients(&mut self, now: Instant) {
        let expired: Vec<usize> = self
            .clients
            .iter()
            .filter(|(_, c)| now.duration_since(c.active) >= CLIENT_IDLE || now.duration_since(c.opened) >= CLIENT_LIFETIME)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(mut client) = self.clients.remove(&id) {
                let _ = self.poll.registry().deregister(&mut client.stream);
            }
        }
    }

    fn prune_expired(&mut self, now_ms: u64) -> bool {
        let before = self.mappings.len();
        self.mappings.retain(|_, m| !m.is_expired(now_ms));
        let removed = before.saturating_sub(self.mappings.len());
        if removed > 0 {
            self.stats.mappings_expired += removed as u64;
            true
        } else {
            false
        }
    }

    fn handle_http_request(&mut self, req: &HttpRequest, peer: SocketAddr, endpoint: &LanEndpoint, bound_port: u16) -> Vec<u8> {
        self.stats.http_requests += 1;
        let Some(cfg) = self.config.clone() else {
            return format_http_response("503 Service Unavailable", "text/plain", "service not configured");
        };
        let IpAddr::V4(peer_v4) = peer.ip() else {
            return format_http_response("403 Forbidden", "text/plain", "IPv4 clients only");
        };
        let subnets = self.lan_subnets();
        if !peer_v4.is_loopback() && !cfg.settings.allows_client(peer_v4, &subnets) {
            self.stats.mappings_rejected += 1;
            return format_http_response("403 Forbidden", "text/plain", "client subnet not allowed");
        }

        // Devices use the address of the location that discovery names. A name
        // instead means a web page of that name, whose browser was then given
        // this address for it, and an origin means a page of another site:
        // both would act as the device that shows them.
        if req.headers.get("host").is_some_and(|host| !is_address(host)) || req.headers.contains_key("origin") {
            return format_http_response("403 Forbidden", "text/plain", "not for web pages");
        }

        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/rootDesc.xml") | ("GET", "/") => {
                let xml = render_root_desc_xml(&cfg.settings.friendly_name, &cfg.udn, endpoint.ip, bound_port);
                format_http_response("200 OK", "text/xml; charset=\"utf-8\"", &xml)
            }
            ("GET", "/WANIPCn.xml") => format_http_response("200 OK", "text/xml; charset=\"utf-8\"", render_wan_ip_scpd_xml()),
            ("GET", "/WANCfg.xml") => format_http_response("200 OK", "text/xml; charset=\"utf-8\"", render_wan_cfg_scpd_xml()),
            ("POST", "/ctl/IPConn") | ("POST", "/ctl/WANCfg") => self.handle_soap_request(req, peer_v4, endpoint, &cfg),
            _ => format_http_response("404 Not Found", "text/plain", "not found"),
        }
    }

    fn handle_soap_request(&mut self, req: &HttpRequest, peer_ip: Ipv4Addr, endpoint: &LanEndpoint, cfg: &ServerConfig) -> Vec<u8> {
        self.stats.soap_requests += 1;
        let now_ms = js::now_ms();
        let expired_any = self.prune_expired(now_ms);
        if expired_any {
            self.notify_mappings_changed();
        }

        let Some(raw_action) = req.headers.get("soapaction") else {
            return soap_err(ERR_INVALID_ACTION, "Missing SOAPAction header");
        };
        let Some((service, action)) = parse_soap_action(raw_action) else {
            return soap_err(ERR_INVALID_ACTION, "Malformed SOAPAction header");
        };

        if service == URN_WAN_CFG_V1 {
            return match action.as_str() {
                "GetCommonLinkProperties" => soap_ok(
                    &service,
                    &action,
                    &[
                        ("NewWANAccessType", "Ethernet".to_string()),
                        ("NewLayer1UpstreamMaxBitRate", "1000000000".to_string()),
                        ("NewLayer1DownstreamMaxBitRate", "1000000000".to_string()),
                        ("NewPhysicalLinkStatus", if cfg.wan_connected { "Up" } else { "Down" }.to_string()),
                    ],
                ),
                "GetTotalBytesSent" => soap_ok(&service, &action, &[("NewTotalBytesSent", "0".to_string())]),
                "GetTotalBytesReceived" => soap_ok(&service, &action, &[("NewTotalBytesReceived", "0".to_string())]),
                "GetTotalPacketsSent" => soap_ok(&service, &action, &[("NewTotalPacketsSent", "0".to_string())]),
                "GetTotalPacketsReceived" => soap_ok(&service, &action, &[("NewTotalPacketsReceived", "0".to_string())]),
                _ => soap_err(ERR_INVALID_ACTION, "Unsupported WANCommonInterfaceConfig action"),
            };
        }

        if service != URN_WAN_IP_CONN_V1 && service != URN_WAN_IP_CONN_V2 {
            return soap_err(ERR_INVALID_ACTION, "Unsupported service URN");
        }

        match action.as_str() {
            "GetConnectionTypeInfo" => soap_ok(
                &service,
                &action,
                &[
                    ("NewConnectionType", "IP_Routed".to_string()),
                    ("NewPossibleConnectionTypes", "IP_Routed".to_string()),
                ],
            ),
            "GetStatusInfo" => soap_ok(
                &service,
                &action,
                &[
                    ("NewConnectionStatus", if cfg.wan_connected { "Connected" } else { "Disconnected" }.to_string()),
                    ("NewLastConnectionError", "ERROR_NONE".to_string()),
                    ("NewUptime", self.started_at.elapsed().as_secs().to_string()),
                ],
            ),
            "GetNATRSIPStatus" => soap_ok(
                &service,
                &action,
                &[("NewRSIPAvailable", "0".to_string()), ("NewNATEnabled", "1".to_string())],
            ),
            "GetExternalIPAddress" => soap_ok(
                &service,
                &action,
                &[("NewExternalIPAddress", cfg.wan_ip.map(|ip| ip.to_string()).unwrap_or_default())],
            ),
            "GetGenericPortMappingEntry" => {
                let Some(idx_str) = extract_xml_tag(&req.body, "NewPortMappingIndex") else {
                    return soap_err(ERR_INVALID_ARGS, "NewPortMappingIndex is required");
                };
                let Ok(index) = idx_str.parse::<usize>() else {
                    return soap_err(ERR_INVALID_ARGS, "Invalid NewPortMappingIndex");
                };
                let Some(m) = self.mappings.values().nth(index) else {
                    return soap_err(ERR_NO_SUCH_ENTRY, "SpecifiedArrayIndexInvalid");
                };
                soap_ok(
                    &service,
                    &action,
                    &[
                        ("NewRemoteHost", String::new()),
                        ("NewExternalPort", m.external_port.to_string()),
                        ("NewProtocol", m.protocol.upper().to_string()),
                        ("NewInternalPort", m.internal_port.to_string()),
                        ("NewInternalClient", m.internal_ip.to_string()),
                        ("NewEnabled", "1".to_string()),
                        ("NewPortMappingDescription", m.description.clone()),
                        ("NewLeaseDuration", m.remaining_seconds(now_ms).to_string()),
                    ],
                )
            }
            "GetSpecificPortMappingEntry" => {
                let remote = extract_xml_tag(&req.body, "NewRemoteHost").unwrap_or_default();
                if !remote.is_empty() && remote != "*" {
                    return soap_err(ERR_ONLY_WILDCARD_REMOTE, "RemoteHostOnlySupportsWildcard");
                }
                let Some(ext_port) = extract_xml_tag(&req.body, "NewExternalPort").and_then(|s| s.parse::<u16>().ok()).filter(|&p| p > 0) else {
                    return soap_err(ERR_INVALID_ARGS, "Invalid NewExternalPort");
                };
                let Some(proto) = extract_xml_tag(&req.body, "NewProtocol").and_then(|s| Protocol::parse(&s)) else {
                    return soap_err(ERR_INVALID_ARGS, "Invalid NewProtocol");
                };
                let Some(m) = self.mappings.get(&(proto, ext_port)) else {
                    return soap_err(ERR_NO_SUCH_ENTRY, "NoSuchEntryInArray");
                };
                soap_ok(
                    &service,
                    &action,
                    &[
                        ("NewInternalPort", m.internal_port.to_string()),
                        ("NewInternalClient", m.internal_ip.to_string()),
                        ("NewEnabled", "1".to_string()),
                        ("NewPortMappingDescription", m.description.clone()),
                        ("NewLeaseDuration", m.remaining_seconds(now_ms).to_string()),
                    ],
                )
            }
            "AddPortMapping" => self.soap_add_port_mapping(&service, &action, &req.body, peer_ip, endpoint, cfg, now_ms),
            "DeletePortMapping" => self.soap_delete_port_mapping(&service, &action, &req.body, peer_ip, cfg),
            _ => soap_err(ERR_INVALID_ACTION, "Unsupported WANIPConnection action"),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn soap_add_port_mapping(
        &mut self,
        service: &str,
        action: &str,
        body: &str,
        peer_ip: Ipv4Addr,
        endpoint: &LanEndpoint,
        cfg: &ServerConfig,
        now_ms: u64,
    ) -> Vec<u8> {
        if cfg.host_read_only {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "Router is in read-only mode");
        }
        if cfg.settings.soap_read_only {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "UPnP service is in read-only mode");
        }
        let remote = extract_xml_tag(body, "NewRemoteHost").unwrap_or_default();
        if !remote.is_empty() && remote != "*" {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ONLY_WILDCARD_REMOTE, "RemoteHostOnlySupportsWildcard");
        }
        let Some(ext_port) = extract_xml_tag(body, "NewExternalPort").and_then(|s| s.parse::<u16>().ok()).filter(|&p| p > 0) else {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_INVALID_ARGS, "Invalid NewExternalPort");
        };
        let Some(int_port) = extract_xml_tag(body, "NewInternalPort").and_then(|s| s.parse::<u16>().ok()).filter(|&p| p > 0) else {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_INVALID_ARGS, "Invalid NewInternalPort");
        };
        let Some(proto) = extract_xml_tag(body, "NewProtocol").and_then(|s| Protocol::parse(&s)) else {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_INVALID_ARGS, "Invalid NewProtocol");
        };
        let Some(int_ip) = extract_xml_tag(body, "NewInternalClient").and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_INVALID_ARGS, "Invalid NewInternalClient");
        };
        let enabled = extract_xml_tag(body, "NewEnabled").unwrap_or_else(|| "1".to_string());
        if enabled == "0" || enabled.eq_ignore_ascii_case("false") {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_INVALID_ARGS, "Disabled port mappings are not supported");
        }
        let requested_lease = extract_xml_tag(body, "NewLeaseDuration")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let description = sanitize_description(&extract_xml_tag(body, "NewPortMappingDescription").unwrap_or_default());

        // Policy enforcement: secure_mode, client CIDR whitelist, port range whitelist.
        if cfg.settings.secure_mode && int_ip != peer_ip {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_CONFLICT_MAPPING, "Secure mode requires NewInternalClient to match requester IP");
        }
        // A mapping to the router itself (its LAN address, or loopback) would
        // open the router's own services to the WAN.
        if cfg.lan_endpoints.iter().any(|e| e.ip == int_ip) {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "Internal client must not be the router");
        }
        let subnets = self.lan_subnets();
        if !cfg.settings.allows_client(int_ip, &subnets) {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "Internal client IP is not in allowed client subnets");
        }
        if !cfg.settings.allows_external_port(ext_port) {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "External port is outside allowed port whitelist");
        }
        if !cfg.settings.allows_internal_port(int_port) {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "Internal port is outside allowed port whitelist");
        }

        let key = (proto, ext_port);
        if let Some(existing) = self.mappings.get(&key) {
            if existing.internal_ip != int_ip {
                self.stats.mappings_rejected += 1;
                return soap_err(ERR_CONFLICT_MAPPING, "ConflictInMappingEntry");
            }
        } else if self.mappings.len() >= cfg.settings.max_mappings
            || self.mappings.values().filter(|m| m.internal_ip == int_ip).count() >= max_mappings_per_client(cfg.settings.max_mappings)
        {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "Maximum port mappings limit reached");
        } else if router_port_in_use(proto, ext_port, cfg.wan_ip) {
            // The mapping would take the router's own service on this port
            // (the panel, SSH, ...) away from the WAN side.
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_CONFLICT_MAPPING, "ConflictInMappingEntry");
        }

        let effective = cfg.settings.effective_lease_seconds(requested_lease);
        let (lease_duration, expires_at_ms) = match effective {
            None => (0, None),
            Some(secs) => (secs, Some(now_ms.saturating_add(u64::from(secs) * 1000))),
        };

        let mapping = Mapping {
            protocol: proto,
            external_port: ext_port,
            internal_ip: int_ip,
            internal_port: int_port,
            description,
            lease_duration,
            created_at_ms: now_ms,
            expires_at_ms,
            lan_interface: endpoint.interface.clone(),
            requester_ip: peer_ip,
        };
        self.mappings.insert(key, mapping);
        self.stats.mappings_added += 1;
        self.notify_mappings_changed();
        soap_ok(service, action, &[])
    }

    fn soap_delete_port_mapping(
        &mut self,
        service: &str,
        action: &str,
        body: &str,
        peer_ip: Ipv4Addr,
        cfg: &ServerConfig,
    ) -> Vec<u8> {
        if cfg.host_read_only {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "Router is in read-only mode");
        }
        if cfg.settings.soap_read_only {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "UPnP service is in read-only mode");
        }
        let remote = extract_xml_tag(body, "NewRemoteHost").unwrap_or_default();
        if !remote.is_empty() && remote != "*" {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ONLY_WILDCARD_REMOTE, "RemoteHostOnlySupportsWildcard");
        }
        let Some(ext_port) = extract_xml_tag(body, "NewExternalPort").and_then(|s| s.parse::<u16>().ok()).filter(|&p| p > 0) else {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_INVALID_ARGS, "Invalid NewExternalPort");
        };
        let Some(proto) = extract_xml_tag(body, "NewProtocol").and_then(|s| Protocol::parse(&s)) else {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_INVALID_ARGS, "Invalid NewProtocol");
        };
        let key = (proto, ext_port);
        let Some(existing) = self.mappings.get(&key) else {
            return soap_err(ERR_NO_SUCH_ENTRY, "NoSuchEntryInArray");
        };
        if cfg.settings.secure_mode && existing.internal_ip != peer_ip {
            self.stats.mappings_rejected += 1;
            return soap_err(ERR_ACTION_FAILED, "Secure mode forbids deleting another client's mapping");
        }
        self.mappings.remove(&key);
        self.stats.mappings_deleted += 1;
        self.notify_mappings_changed();
        soap_ok(service, action, &[])
    }

    fn notify_mappings_changed(&mut self) {
        self.reports.due = true;
        self.report_changes(Instant::now());
    }

    fn report_changes(&mut self, now: Instant) {
        if !self.reports.take(now) {
            return;
        }
        let _ = self.host.post(&json!({"service": "upnp", "event": "mappings_changed"}));
    }
}

/// Half of all, so that one device leaves some to the others.
fn max_mappings_per_client(max_mappings: usize) -> usize {
    (max_mappings / 2).max(8)
}

/// Whether a Host header names an address, with or without a port.
fn is_address(host: &str) -> bool {
    let host = host.trim();
    host.is_empty() || host.parse::<IpAddr>().is_ok() || host.parse::<SocketAddr>().is_ok()
}

fn soap_ok(service: &str, action: &str, fields: &[(&str, String)]) -> Vec<u8> {
    let xml = render_soap_response(service, action, fields);
    format_http_response("200 OK", "text/xml; charset=\"utf-8\"", &xml)
}

fn soap_err(code: u16, desc: &str) -> Vec<u8> {
    let xml = render_soap_fault(code, desc);
    format_http_response("500 Internal Server Error", "text/xml; charset=\"utf-8\"", &xml)
}

fn flush_client(client: &mut ClientConn, registry: &Registry, token_id: usize) -> bool {
    while client.sent < client.output.len() {
        match client.stream.write(&client.output[client.sent..]) {
            Ok(0) => return false,
            Ok(n) => client.sent += n,
            Err(err) if err.kind() == ErrorKind::WouldBlock => break,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    let waiting = client.sent < client.output.len();
    if waiting != client.writing {
        let interest = if waiting { Interest::READABLE | Interest::WRITABLE } else { Interest::READABLE };
        if registry.reregister(&mut client.stream, Token(token_id), interest).is_err() {
            return false;
        }
        client.writing = waiting;
    }
    true
}

/// Whether the router itself has a socket on `port` that a mapping on the
/// WAN address would take over: a listening TCP or a bound UDP socket on a
/// wildcard address or the WAN address. Read from /proc/net (Linux; other
/// systems have nothing to check).
fn router_port_in_use(proto: Protocol, port: u16, wan_ip: Option<Ipv4Addr>) -> bool {
    let (files, tcp) = match proto {
        Protocol::Tcp => (["/proc/net/tcp", "/proc/net/tcp6"], true),
        Protocol::Udp => (["/proc/net/udp", "/proc/net/udp6"], false),
    };
    files.iter().any(|file| std::fs::read_to_string(file).map(|text| proc_net_port_in_use(&text, tcp, port, wan_ip)).unwrap_or(false))
}

/// One /proc/net/{tcp,udp}[6] table: `local_address` is the address as the
/// kernel's in-memory words in hex, then the port in hex; `st` is 0A for a
/// listening TCP socket and 07 for a UDP socket that is not connected.
pub(crate) fn proc_net_port_in_use(text: &str, tcp: bool, port: u16, wan_ip: Option<Ipv4Addr>) -> bool {
    text.lines().skip(1).any(|line| {
        let mut fields = line.split_whitespace();
        let (Some(_), Some(local), Some(_), Some(state)) = (fields.next(), fields.next(), fields.next(), fields.next()) else {
            return false;
        };
        if state != if tcp { "0A" } else { "07" } {
            return false;
        }
        let Some((addr, hex_port)) = local.split_once(':') else {
            return false;
        };
        if u16::from_str_radix(hex_port, 16).ok() != Some(port) {
            return false;
        }
        if addr.bytes().all(|b| b == b'0') {
            return true;
        }
        addr.len() == 8 && u32::from_str_radix(addr, 16).is_ok_and(|v| Some(Ipv4Addr::from(v.to_ne_bytes())) == wan_ip)
    })
}

fn bind_tcp_listener(addr: SocketAddr) -> std::io::Result<(TcpListener, SocketAddr)> {
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(SockProto::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(64)?;
    let std_listener: std::net::TcpListener = sock.into();
    let bound = std_listener.local_addr()?;
    Ok((TcpListener::from_std(std_listener), bound))
}

fn bind_ssdp_socket(port: u16, endpoints: &[LanEndpoint]) -> std::io::Result<(UdpSocket, SocketAddr)> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(SockProto::UDP))?;
    sock.set_reuse_address(true)?;
    sock.set_nonblocking(true)?;
    let bind_addr = if port == SSDP_PORT {
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)
    } else {
        SocketAddrV4::new(endpoints[0].ip, port)
    };
    sock.bind(&SocketAddr::V4(bind_addr).into())?;
    if port == SSDP_PORT {
        for ep in endpoints {
            let _ = sock.join_multicast_v4(&SSDP_MULTICAST_ADDR, &ep.ip);
        }
    }
    let std_sock: std::net::UdpSocket = sock.into();
    let bound = std_sock.local_addr()?;
    Ok((UdpSocket::from_std(std_sock), bound))
}

#[cfg(test)]
#[path = "fuzz_tests.rs"]
mod fuzz_tests;
