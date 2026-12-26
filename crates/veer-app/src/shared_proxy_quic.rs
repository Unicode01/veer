//! Port of internal/app/shared_proxy_quic.go: the sites' QUIC port (UDP
//! 443). Initials are buffered per (client endpoint, connection ID) until
//! their ClientHello names a site; then a connected UDP socket to the
//! site's HTTPS backend carries the session both ways (replies leave from
//! the address and interface the client reached). Sessions are found by
//! the long header's destination CID, a short header's CID of 1..20 bytes,
//! or as the endpoint's only session; up to 16 CIDs are learned from the
//! backend's source CIDs. Idle sessions end after 120 s, ones without an
//! answer after 30 s, unfinished handshakes after 15 s.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use veer_gocompat::log;
use veer_sys::socketio::ReplySocketInfo;

use crate::gocontext::Ctx;
use crate::gosync::Mutex;
use crate::ip_family::udp_listen_network_for_ip;
use crate::listener_set::{next_udp_session_id, UDP_CLEANUP_INTERVAL, UDP_NAT_IDLE_TIMEOUT, UDP_NAT_UNANSWERED_TIMEOUT, UDP_PACKET_BUFFER_SIZE, USERSPACE_UDP_SESSIONS};
use crate::runtime_support::{
    configure_udp_conn_buffers, control_bind_to_device, dial_outbound_udp, enable_udp_reply_packet_info, read_udp_with_reply_info, udp_reply_key,
    udp_reply_packet_info_buffer_size, write_udp_with_reply_info, UdpReplyInfo,
};
use crate::shared_proxy::{SharedProxyEngine, SiteStats};
use crate::shared_proxy_quic_initial::{
    new_shared_quic_crypto_accumulator, parse_shared_quic_long_header, SharedQuicCryptoAccumulator, SharedQuicPacketType, SHARED_QUIC_MAX_CONNECTION_ID_BYTES,
    SHARED_QUIC_VERSION1, SHARED_QUIC_VERSION2,
};
use crate::worker::gonet::{go_listen_udp, resolve_literal_addr};
use crate::worker::{dial_transparent_udp, UdpListener};

pub const SHARED_QUIC_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
pub const SHARED_QUIC_MAX_PENDING_HANDSHAKES: usize = 256;
pub const SHARED_QUIC_MAX_PENDING_DATAGRAMS: usize = 64;
pub const SHARED_QUIC_MAX_PENDING_BYTES: usize = 128 * 1024;
pub const SHARED_QUIC_TOTAL_PENDING_BYTES: usize = 8 * 1024 * 1024;
pub const SHARED_QUIC_MAX_SESSION_CIDS: usize = 16;
/// A client pads every datagram with an Initial to this size at least, and
/// a server drops smaller ones (RFC 9000, 14.1).
pub const SHARED_QUIC_MIN_INITIAL_DATAGRAM: usize = 1200;

/// Go `sharedQUICAlias`: endpoint, CID length and CID bytes; empty when
/// the endpoint or CID is missing or the CID is too long.
pub fn shared_quic_alias(endpoint_key: &str, cid: &[u8]) -> Vec<u8> {
    if endpoint_key.is_empty() || cid.is_empty() || cid.len() > SHARED_QUIC_MAX_CONNECTION_ID_BYTES {
        return Vec::new();
    }
    let mut alias = Vec::with_capacity(endpoint_key.len() + cid.len() + 4);
    alias.extend_from_slice(endpoint_key.as_bytes());
    alias.push(0);
    alias.extend_from_slice(cid.len().to_string().as_bytes());
    alias.push(0);
    alias.extend_from_slice(cid);
    alias
}

/// Go `sharedQUICAliases`: the distinct non-empty aliases.
pub fn shared_quic_aliases(endpoint_key: &str, cids: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut aliases: Vec<Vec<u8>> = Vec::with_capacity(cids.len());
    for cid in cids {
        let alias = shared_quic_alias(endpoint_key, cid);
        if alias.is_empty() || aliases.contains(&alias) {
            continue;
        }
        aliases.push(alias);
    }
    aliases
}

/// Go `listenSharedProxyQUIC(ctx, iface, addr)`.
pub fn listen_shared_proxy_quic(iface: &str, addr: &str) -> Result<UdpListener> {
    let (host, _) = veer_sys::netutil::split_host_port(addr).map_err(|err| anyhow!("parse QUIC listen address {addr}: {err:#}"))?;
    let control = control_bind_to_device(iface);
    let socket = go_listen_udp(udp_listen_network_for_ip(&host), addr, control.as_ref()).map_err(|err| anyhow!("QUIC listen {addr}: {err:#}"))?;
    let info = enable_udp_reply_packet_info(&socket).map_err(|err| anyhow!("QUIC listen {addr} enable packet info: {err:#}"))?;
    let _ = configure_udp_conn_buffers(&socket);
    Ok(UdpListener { socket, info })
}

/// Go `sharedQUICPending`.
struct Pending {
    id: u64,
    aliases: HashSet<Vec<u8>>,
    crypto: SharedQuicCryptoAccumulator,
    datagrams: Vec<Vec<u8>>,
    buffered: usize,
    last_activity: Instant,
}

/// Go `sharedQUICSession` (its mutable fields live in [`RelayState`]).
pub struct SharedQuicSession {
    pub id: u64,
    pub endpoint_key: String,
    pub client: SocketAddr,
    pub reply: UdpReplyInfo,
    pub backend: String,
    pub domain: String,
    pub conn: Arc<UdpSocket>,
    pub stats: Option<Arc<SiteStats>>,
    closed: Ctx,
}

struct SessionState {
    session: Arc<SharedQuicSession>,
    aliases: HashSet<Vec<u8>>,
    last_activity: Instant,
    /// The backend has answered.
    answered: bool,
    /// The client has spoken again after an answer.
    confirmed: bool,
}

/// The fields Go's `relay.mu` guarded.
#[derive(Default)]
struct RelayState {
    pending: HashMap<u64, Pending>,
    pending_by_alias: HashMap<Vec<u8>, u64>,
    pending_bytes: usize,
    sessions: HashMap<u64, SessionState>,
    sessions_by_alias: HashMap<Vec<u8>, u64>,
    sessions_by_endpoint: HashMap<String, BTreeSet<u64>>,
}

/// Go `sharedQUICRelay`.
pub struct SharedQuicRelay {
    proxy: Arc<SharedProxyEngine>,
    conn: Arc<UdpSocket>,
    info: ReplySocketInfo,
    state: Mutex<RelayState>,
}

impl SharedProxyEngine {
    /// Go `serveQUIC(ctx, conn, addr)`.
    pub async fn serve_quic(self: &Arc<Self>, ctx: &Ctx, conn: UdpListener, addr: &str) {
        let socket = match UdpSocket::from_std(conn.socket) {
            Ok(socket) => Arc::new(socket),
            Err(err) => {
                log::printf!("shared proxy QUIC {addr}: {err}");
                return;
            }
        };
        let relay = Arc::new(SharedQuicRelay::new(self.clone(), socket, conn.info));
        if let Err(err) = relay.run(ctx).await {
            if !ctx.is_done() {
                log::printf!("shared proxy QUIC {addr}: {err:#}");
            }
        }
    }
}

impl SharedQuicRelay {
    pub fn new(proxy: Arc<SharedProxyEngine>, conn: Arc<UdpSocket>, info: ReplySocketInfo) -> SharedQuicRelay {
        SharedQuicRelay { proxy, conn, info, state: Mutex::new(RelayState::default()) }
    }

    /// Go `run`.
    pub async fn run(self: &Arc<Self>, ctx: &Ctx) -> Result<()> {
        let mut buf = vec![0u8; UDP_PACKET_BUFFER_SIZE];
        let mut oob = vec![0u8; udp_reply_packet_info_buffer_size()];
        let mut next_cleanup = tokio::time::Instant::now() + UDP_CLEANUP_INTERVAL;
        let result = loop {
            let read = tokio::select! {
                biased;
                _ = ctx.done() => break Ok(()),
                _ = tokio::time::sleep_until(next_cleanup) => {
                    self.cleanup(Instant::now());
                    next_cleanup = tokio::time::Instant::now() + UDP_CLEANUP_INTERVAL;
                    continue;
                }
                read = self.conn.async_io(Interest::READABLE, || read_udp_with_reply_info(&*self.conn, &self.info, &mut buf, &mut oob)) => read,
            };
            let now = Instant::now();
            let (n, client, reply) = match read {
                Ok(read) => read,
                Err(_) if ctx.is_done() => break Ok(()),
                Err(err) => break Err(anyhow!("read udp: {}", veer_gocompat::os::io_text(&err))),
            };
            if tokio::time::Instant::now() >= next_cleanup {
                self.cleanup(now);
                next_cleanup = tokio::time::Instant::now() + UDP_CLEANUP_INTERVAL;
            }
            if n == 0 {
                continue;
            }
            let packet = &buf[..n];
            let endpoint_key = udp_reply_key(Some(&client), &reply);
            if let Some(session) = self.find_session(&endpoint_key, packet) {
                self.forward_to_backend(&session, packet, now).await;
                continue;
            }
            self.handle_initial(ctx, &endpoint_key, client, reply, packet.to_vec(), now).await;
        };
        self.close_all();
        result
    }

    /// Go `handleInitial`.
    async fn handle_initial(self: &Arc<Self>, ctx: &Ctx, endpoint_key: &str, client: SocketAddr, reply: UdpReplyInfo, packet: Vec<u8>, now: Instant) {
        let Ok(header) = parse_shared_quic_long_header(&packet) else { return };
        if header.typ != SharedQuicPacketType::Initial || (header.version != SHARED_QUIC_VERSION1 && header.version != SHARED_QUIC_VERSION2) {
            return;
        }
        if packet.len() < SHARED_QUIC_MIN_INITIAL_DATAGRAM {
            return;
        }
        let alias_candidates = shared_quic_aliases(endpoint_key, &[&header.dcid]);
        let (domain, datagrams, aliases) = {
            let mut state = self.state.lock();
            let mut pending_id = None;
            for alias in &alias_candidates {
                let Some(candidate) = state.pending_by_alias.get(alias).copied() else { continue };
                if pending_id.is_some_and(|p| p != candidate) {
                    return;
                }
                pending_id = Some(candidate);
            }
            // Most ClientHellos come in one datagram and need no waiting place.
            let mut waiting = pending_id.and_then(|id| take_pending_locked(&mut state, id)).unwrap_or_else(|| Pending {
                id: next_udp_session_id(),
                aliases: HashSet::new(),
                crypto: new_shared_quic_crypto_accumulator(),
                datagrams: Vec::new(),
                buffered: 0,
                last_activity: now,
            });
            if waiting.datagrams.len() >= SHARED_QUIC_MAX_PENDING_DATAGRAMS || waiting.buffered + packet.len() > SHARED_QUIC_MAX_PENDING_BYTES {
                return;
            }
            let Ok((domain, complete)) = waiting.crypto.feed(&packet) else { return };
            waiting.last_activity = now;
            waiting.buffered += packet.len();
            waiting.datagrams.push(packet);
            waiting.aliases.extend(alias_candidates);
            if !complete {
                insert_pending_locked(&mut state, waiting);
                return;
            }
            let domain = String::from_utf8_lossy(&domain);
            let domain = veer_gocompat::strings::to_lower(crate::config::go_trim_space(&domain).strip_suffix('.').unwrap_or(crate::config::go_trim_space(&domain)));
            (domain, waiting.datagrams, waiting.aliases.into_iter().collect::<Vec<_>>())
        };

        let Some(route) = self.proxy.quic_route(&domain) else { return };
        let target = match resolve_literal_addr(&route.backend) {
            Ok(resolved) => SocketAddr::new(veer_sys::goip::canonical(&resolved.ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))), resolved.port),
            Err(err) => {
                log::printf!("shared proxy QUIC resolve {domain} -> {}: {err:#}", route.backend);
                return;
            }
        };
        if !USERSPACE_UDP_SESSIONS.try_acquire() {
            return;
        }
        let dialed = if route.transparent {
            let client_ip = client.ip();
            tokio::task::spawn_blocking(move || dial_transparent_udp(&client_ip, "", &target)).await.map_err(|err| anyhow!("{err}")).and_then(|r| r)
        } else {
            dial_outbound_udp(&target, "", &route.source_ip).and_then(|s| {
                s.set_nonblocking(true)?;
                Ok(s)
            })
        };
        let conn = match dialed.and_then(|s| UdpSocket::from_std(s).map_err(anyhow::Error::from)) {
            Ok(conn) => Arc::new(conn),
            Err(err) => {
                USERSPACE_UDP_SESSIONS.release();
                log::printf!("shared proxy QUIC dial {domain} -> {}: {err:#}", route.backend);
                return;
            }
        };
        let session = Arc::new(SharedQuicSession {
            id: next_udp_session_id(),
            endpoint_key: endpoint_key.to_string(),
            client,
            reply,
            backend: route.backend.clone(),
            domain,
            conn,
            stats: route.stats.clone(),
            closed: Ctx::background(),
        });
        {
            let mut state = self.state.lock();
            if aliases.iter().any(|alias| state.sessions_by_alias.contains_key(alias)) {
                drop(state);
                USERSPACE_UDP_SESSIONS.release();
                return;
            }
            for alias in &aliases {
                state.sessions_by_alias.insert(alias.clone(), session.id);
            }
            state.sessions.insert(session.id, SessionState { session: session.clone(), aliases: aliases.into_iter().collect(), last_activity: now, answered: false, confirmed: false });
            state.sessions_by_endpoint.entry(session.endpoint_key.clone()).or_default().insert(session.id);
        }
        let (relay, id) = (Arc::downgrade(self), session.id);
        USERSPACE_UDP_SESSIONS.opened(id, move || {
            if let Some(relay) = relay.upgrade() {
                relay.remove_session(id);
            }
        });
        if let Some(stats) = &session.stats {
            stats.total_conns.fetch_add(1, Ordering::Relaxed);
            stats.active_conns.fetch_add(1, Ordering::Relaxed);
        }
        {
            let (relay, session, ctx) = (self.clone(), session.clone(), ctx.clone());
            tokio::spawn(async move { relay.read_backend(&ctx, &session).await });
        }
        for datagram in datagrams {
            if !self.forward_to_backend(&session, &datagram, Instant::now()).await {
                return;
            }
        }
    }

    /// Go `findSession`.
    pub fn find_session(&self, endpoint_key: &str, packet: &[u8]) -> Option<Arc<SharedQuicSession>> {
        let first = *packet.first()?;
        let state = self.state.lock();
        let lookup = |alias: &[u8]| state.sessions_by_alias.get(alias).and_then(|id| state.sessions.get(id)).map(|s| s.session.clone());
        if first & 0x80 != 0 {
            let header = parse_shared_quic_long_header(packet).ok()?;
            return lookup(&shared_quic_alias(endpoint_key, &header.dcid));
        }
        let mut matched: Option<Arc<SharedQuicSession>> = None;
        let max_cid_len = (packet.len() - 1).min(SHARED_QUIC_MAX_CONNECTION_ID_BYTES);
        for cid_len in 1..=max_cid_len {
            let Some(candidate) = lookup(&shared_quic_alias(endpoint_key, &packet[1..1 + cid_len])) else { continue };
            if matched.as_ref().is_some_and(|m| m.id != candidate.id) {
                return None;
            }
            matched = Some(candidate);
        }
        if matched.is_some() {
            return matched;
        }
        // CID rotation is opaque after the handshake. A unique endpoint is
        // still unambiguous; multiplexed endpoints require a known
        // destination CID.
        let endpoint_sessions = state.sessions_by_endpoint.get(endpoint_key)?;
        if endpoint_sessions.len() == 1 {
            let id = endpoint_sessions.iter().next()?;
            return state.sessions.get(id).map(|s| s.session.clone());
        }
        None
    }

    /// Go `forwardToBackend`.
    async fn forward_to_backend(&self, session: &Arc<SharedQuicSession>, packet: &[u8], now: Instant) -> bool {
        {
            let mut state = self.state.lock();
            let Some(entry) = state.sessions.get_mut(&session.id) else { return false };
            entry.last_activity = now;
            if entry.answered && !entry.confirmed {
                entry.confirmed = true;
                USERSPACE_UDP_SESSIONS.settled(session.id);
            }
        }
        if session.conn.send(packet).await.is_err() {
            self.remove_session(session.id);
            return false;
        }
        if let Some(stats) = &session.stats {
            stats.bytes_in.fetch_add(packet.len() as i64, Ordering::Relaxed);
        }
        true
    }

    /// Go `readBackend`.
    async fn read_backend(&self, ctx: &Ctx, session: &Arc<SharedQuicSession>) {
        let mut buf = vec![0u8; UDP_PACKET_BUFFER_SIZE];
        loop {
            let read = tokio::select! {
                _ = session.closed.done() => return,
                read = tokio::time::timeout(UDP_NAT_IDLE_TIMEOUT, session.conn.recv(&mut buf)) => read,
            };
            let n = match read {
                Ok(Ok(n)) => n,
                _ => {
                    self.remove_session(session.id);
                    return;
                }
            };
            if ctx.is_done() {
                self.remove_session(session.id);
                return;
            }
            if let Ok(header) = parse_shared_quic_long_header(&buf[..n]) {
                if !header.scid.is_empty() {
                    self.add_session_cid(session, &header.scid);
                }
            }
            {
                let mut state = self.state.lock();
                let Some(entry) = state.sessions.get_mut(&session.id) else { return };
                entry.last_activity = Instant::now();
                entry.answered = true;
            }
            if let Some(stats) = &session.stats {
                stats.bytes_out.fetch_add(n as i64, Ordering::Relaxed);
            }
            let written = self.conn.async_io(Interest::WRITABLE, || write_udp_with_reply_info(&*self.conn, &self.info, &buf[..n], &session.client, &session.reply)).await;
            if let Err(err) = written {
                log::printf!("shared proxy QUIC reply {} <- {}: {}", session.domain, session.backend, veer_gocompat::os::io_text(&err));
                self.remove_session(session.id);
                return;
            }
        }
    }

    /// Go `addSessionCID`.
    pub fn add_session_cid(&self, session: &SharedQuicSession, cid: &[u8]) {
        let alias = shared_quic_alias(&session.endpoint_key, cid);
        if alias.is_empty() {
            return;
        }
        let mut state = self.state.lock();
        if !state.sessions.contains_key(&session.id) {
            return;
        }
        if state.sessions_by_alias.get(&alias).is_some_and(|existing| *existing != session.id) {
            return;
        }
        let entry = state.sessions.get_mut(&session.id).expect("present");
        if !entry.aliases.contains(&alias) && entry.aliases.len() >= SHARED_QUIC_MAX_SESSION_CIDS {
            return;
        }
        entry.aliases.insert(alias.clone());
        state.sessions_by_alias.insert(alias, session.id);
    }

    /// The number of CIDs a session answers to (tests).
    pub fn session_cid_count(&self, id: u64) -> usize {
        self.state.lock().sessions.get(&id).map(|s| s.aliases.len()).unwrap_or(0)
    }

    /// Go `cleanup`.
    fn cleanup(&self, now: Instant) {
        let stale: Vec<u64> = {
            let mut state = self.state.lock();
            let expired: Vec<u64> = state.pending.iter().filter(|(_, p)| now.saturating_duration_since(p.last_activity) > SHARED_QUIC_HANDSHAKE_TIMEOUT).map(|(id, _)| *id).collect();
            for id in expired {
                take_pending_locked(&mut state, id);
            }
            let limit = |s: &SessionState| if s.answered { UDP_NAT_IDLE_TIMEOUT } else { UDP_NAT_UNANSWERED_TIMEOUT };
            state.sessions.iter().filter(|(_, s)| now.saturating_duration_since(s.last_activity) > limit(s)).map(|(id, _)| *id).collect()
        };
        for id in stale {
            self.remove_session(id);
        }
    }

    /// Go `removeSession`.
    fn remove_session(&self, id: u64) {
        let session = {
            let mut state = self.state.lock();
            let Some(entry) = state.sessions.remove(&id) else { return };
            for alias in &entry.aliases {
                if state.sessions_by_alias.get(alias) == Some(&id) {
                    state.sessions_by_alias.remove(alias);
                }
            }
            if let Some(endpoint) = state.sessions_by_endpoint.get_mut(&entry.session.endpoint_key) {
                endpoint.remove(&id);
                if endpoint.is_empty() {
                    state.sessions_by_endpoint.remove(&entry.session.endpoint_key);
                }
            }
            entry.session
        };
        if let Some(stats) = &session.stats {
            stats.active_conns.fetch_sub(1, Ordering::Relaxed);
        }
        USERSPACE_UDP_SESSIONS.settled(id);
        USERSPACE_UDP_SESSIONS.release();
        session.closed.cancel();
    }

    /// Go `closeAll`.
    fn close_all(&self) {
        let ids: Vec<u64> = {
            let mut state = self.state.lock();
            let pending: Vec<u64> = state.pending.keys().copied().collect();
            for id in pending {
                take_pending_locked(&mut state, id);
            }
            state.sessions.keys().copied().collect()
        };
        for id in ids {
            self.remove_session(id);
        }
    }

    /// Registers a session (tests: Go builds the relay's maps by hand).
    pub fn insert_session_for_test(&self, session: Arc<SharedQuicSession>) {
        let mut state = self.state.lock();
        state.sessions_by_endpoint.entry(session.endpoint_key.clone()).or_default().insert(session.id);
        state.sessions.insert(session.id, SessionState { session, aliases: HashSet::new(), last_activity: Instant::now(), answered: false, confirmed: false });
    }
}

impl SharedQuicSession {
    /// A session (tests).
    pub fn new_for_test(endpoint_key: &str, conn: Arc<UdpSocket>) -> SharedQuicSession {
        SharedQuicSession {
            id: next_udp_session_id(),
            endpoint_key: endpoint_key.to_string(),
            client: "127.0.0.1:1".parse().expect("literal"),
            reply: UdpReplyInfo::default(),
            backend: String::new(),
            domain: String::new(),
            conn,
            stats: None,
            closed: Ctx::background(),
        }
    }
}

/// Go `removePendingLocked`.
fn take_pending_locked(state: &mut RelayState, id: u64) -> Option<Pending> {
    let pending = state.pending.remove(&id)?;
    for alias in &pending.aliases {
        if state.pending_by_alias.get(alias) == Some(&id) {
            state.pending_by_alias.remove(alias);
        }
    }
    state.pending_bytes = state.pending_bytes.saturating_sub(pending.buffered);
    Some(pending)
}

/// The oldest make room: a handshake is over within a round trip, and who
/// sends no more than the start of one does not lock the others out.
fn insert_pending_locked(state: &mut RelayState, pending: Pending) {
    while state.pending.len() >= SHARED_QUIC_MAX_PENDING_HANDSHAKES || state.pending_bytes + pending.buffered > SHARED_QUIC_TOTAL_PENDING_BYTES {
        let Some(oldest) = state.pending.keys().min().copied() else { break };
        take_pending_locked(state, oldest);
    }
    for alias in &pending.aliases {
        state.pending_by_alias.insert(alias.clone(), pending.id);
    }
    state.pending_bytes += pending.buffered;
    state.pending.insert(pending.id, pending);
}

#[cfg(test)]
mod tests;
