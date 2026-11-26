//! Port of internal/app/worker.go: the rule worker process (`--worker --id
//! N --sock S`), its per-rule stats, the diff of a new rule set against the
//! running one, and the TCP and UDP relays of a rule's listeners.
//!
//! Go's goroutines become tokio tasks on a multi-thread runtime the entry
//! point builds; the state Go guarded with `stateMu` sits behind a
//! [`crate::gosync::Mutex`] that is never held across an await. The rule
//! worker and the range worker (range_worker.rs) share one engine
//! ([`engine`]), parameterized by [`engine::UserspaceWorkerKind`]; the IPC
//! client is [`ipc`]; Go's `net` listen/dial behaviour is [`gonet`]; the
//! copy loops are [`tcp_relay`].

pub mod engine;
pub mod gonet;
pub mod ipc;
pub mod tcp_relay;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use veer_gocompat::log;
use veer_sys::socketio::{Dialer, ReplySocketInfo};

use crate::gocontext::Ctx;
use crate::gosync::Mutex;
use crate::ip_family::{tcp_listen_network_for_ip, udp_listen_network_for_ip};
use crate::listener_set::{UDP_CLEANUP_INTERVAL, UDP_NAT_IDLE_TIMEOUT, UDP_PACKET_BUFFER_SIZE, USERSPACE_UDP_NAT_BUDGET};
use crate::model::{IPCMessage, RangeStatsReport, Rule, RuleStatsReport};
use crate::port_validation::valid_forward_ports;
use crate::runtime_support::{
    configure_outbound_tcp_dialer, configure_udp_conn_buffers, control_bind_to_device, dial_outbound_udp, enable_udp_reply_packet_info, read_udp_with_reply_info,
    udp_reply_key, udp_reply_packet_info_buffer_size, write_udp_with_reply_info,
};
use crate::userspace_accept::{accept_userspace_tcp, AcceptError, TcpBudgetPermit};
use crate::userspace_binding::{new_userspace_binding_group, userspace_rule_protocols, UserspaceBindingGroup};
use crate::userspace_transparent_dial::{configure_transparent_tcp_dialer, plan_userspace_transparent_dial};
use gonet::{go_dial_tcp, go_dial_udp, go_listen_tcp, go_listen_udp, join_host_port, resolve_literal_addr, set_go_tcp_conn_options};
pub use pending::{compute_binary_hash, same_userspace_rule_config};
use tcp_relay::proxy_tcp_bidirectional;

/// Go's TCP dial timeout of the relays.
pub const USERSPACE_TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

// ---- stats ----

/// Go `ruleStats`: one rule's (or range's) counters, shared by its
/// endpoints and read by the stats reporter.
#[derive(Debug, Default)]
pub struct RuleStats {
    pub active_conns: AtomicI64,
    pub total_conns: AtomicI64,
    pub rejected_conns: AtomicI64,
    pub bytes_in: AtomicI64,
    pub bytes_out: AtomicI64,
    pub speed_in: AtomicI64,
    pub speed_out: AtomicI64,
    pub nat_table_size: AtomicI64,
    last_bytes_in: AtomicI64,
    last_bytes_out: AtomicI64,
}

impl RuleStats {
    /// Go `updateSpeed`: the byte deltas since the previous call (not per
    /// second: the tick is 1 s or 5 s).
    pub fn update_speed(&self) {
        let cur_in = self.bytes_in.load(Ordering::Relaxed);
        let cur_out = self.bytes_out.load(Ordering::Relaxed);
        let speed_in = (cur_in - self.last_bytes_in.load(Ordering::Relaxed)).max(0);
        let speed_out = (cur_out - self.last_bytes_out.load(Ordering::Relaxed)).max(0);
        self.last_bytes_in.store(cur_in, Ordering::Relaxed);
        self.last_bytes_out.store(cur_out, Ordering::Relaxed);
        self.speed_in.store(speed_in, Ordering::Relaxed);
        self.speed_out.store(speed_out, Ordering::Relaxed);
    }

    /// Go `snapshot`.
    pub fn snapshot(&self, rule_id: i64) -> RuleStatsReport {
        RuleStatsReport {
            rule_id,
            active_conns: self.active_conns.load(Ordering::Relaxed),
            total_conns: self.total_conns.load(Ordering::Relaxed),
            rejected_conns: self.rejected_conns.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
            speed_in: self.speed_in.load(Ordering::Relaxed),
            speed_out: self.speed_out.load(Ordering::Relaxed),
            nat_table_size: self.nat_table_size.load(Ordering::Relaxed),
            icmp_nat_size: 0,
        }
    }

    fn has_activity(&self) -> bool {
        self.active_conns.load(Ordering::Relaxed) > 0 || self.nat_table_size.load(Ordering::Relaxed) > 0
    }
}

/// Go's `map[int64]*ruleStats`.
pub type RuleStatsMap = BTreeMap<i64, Arc<RuleStats>>;

fn inc(stats: &Option<Arc<RuleStats>>, field: impl Fn(&RuleStats) -> &AtomicI64, delta: i64) {
    if let Some(st) = stats {
        field(st).fetch_add(delta, Ordering::Relaxed);
    }
}

/// Go `reuseLiveRuleStats`: the counters of IDs that stay are kept.
pub fn reuse_live_rule_stats(current: Option<&RuleStatsMap>, ids: &[i64]) -> RuleStatsMap {
    ids.iter().map(|id| (*id, current.and_then(|c| c.get(id)).cloned().unwrap_or_default())).collect()
}

/// Go `buildRuleStatsReports` (empty for no stats).
pub fn build_rule_stats_reports(stats: Option<&RuleStatsMap>) -> Vec<RuleStatsReport> {
    stats.map(|m| m.iter().map(|(id, st)| st.snapshot(*id)).collect()).unwrap_or_default()
}

/// Go `buildRangeStatsReports`.
pub fn build_range_stats_reports(stats: Option<&RuleStatsMap>) -> Vec<RangeStatsReport> {
    build_rule_stats_reports(stats)
        .into_iter()
        .map(|snap| RangeStatsReport {
            range_id: snap.rule_id,
            active_conns: snap.active_conns,
            total_conns: snap.total_conns,
            rejected_conns: snap.rejected_conns,
            bytes_in: snap.bytes_in,
            bytes_out: snap.bytes_out,
            speed_in: snap.speed_in,
            speed_out: snap.speed_out,
            nat_table_size: snap.nat_table_size,
            icmp_nat_size: 0,
        })
        .collect()
}

/// Go `ruleStatsMapHasActivity`.
pub fn rule_stats_map_has_activity(stats: Option<&RuleStatsMap>) -> bool {
    stats.is_some_and(|m| m.values().any(|st| st.has_activity()))
}

/// Go `sortedRuleActiveIDs`.
pub fn sorted_rule_active_ids(stats: Option<&RuleStatsMap>) -> Vec<i64> {
    stats.map(|m| m.iter().filter(|(_, st)| st.has_activity()).map(|(id, _)| *id).collect()).unwrap_or_default()
}

/// Go `sortedInt64SetKeys`.
pub fn sorted_int64_set_keys(values: &BTreeSet<i64>) -> Vec<i64> {
    values.iter().copied().collect()
}

// ---- rule bindings and diffs ----

/// Go `ruleBinding`.
#[derive(Debug, Default)]
pub struct RuleBinding {
    pub rule: Rule,
    pub stats: Option<Arc<RuleStats>>,
    pub group: Option<Arc<UserspaceBindingGroup>>,
}

impl RuleBinding {
    /// Go `(*ruleBinding).Stop`.
    pub async fn stop(&self) {
        if let Some(group) = &self.group {
            group.stop().await;
        }
    }
}

/// Go `startRuleBindingWithDegradedState(workerIndex, rule, st)`: the
/// binding and its degradation; an error when nothing could bind.
pub async fn start_rule_binding_with_degraded_state(_worker_index: i64, rule: &Rule, stats: Option<Arc<RuleStats>>) -> Result<(Arc<RuleBinding>, Option<anyhow::Error>)> {
    if !valid_forward_ports(rule.in_port, rule.out_port) {
        return Err(anyhow!("ports must be between 1 and 65535"));
    }
    let group = new_userspace_binding_group(userspace_rule_protocols(rule), stats.clone())?;
    let (bound, degraded) = group.status();
    if bound == 0 {
        group.stop().await;
        return Err(anyhow!("all bindings failed: {}", degraded.map(|e| format!("{e:#}")).unwrap_or_else(|| "%!w(<nil>)".into())));
    }
    Ok((Arc::new(RuleBinding { rule: rule.clone(), stats, group: Some(group) }), degraded))
}

/// Go `startRuleBinding`.
pub async fn start_rule_binding(worker_index: i64, rule: &Rule, stats: Option<Arc<RuleStats>>) -> Result<Arc<RuleBinding>> {
    start_rule_binding_with_degraded_state(worker_index, rule, stats).await.map(|(binding, _)| binding)
}

/// Go `buildRuleConfigMap`.
pub fn build_rule_config_map(rules: &[Rule]) -> BTreeMap<i64, Rule> {
    rules.iter().map(|r| (r.id, r.clone())).collect()
}

/// The result of a diff (Go's four return values): IDs kept running,
/// items to start, IDs to stop (sorted) and the new running set.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigDiff<T> {
    pub keep_ids: BTreeSet<i64>,
    pub start: Vec<T>,
    pub stop_ids: Vec<i64>,
    pub desired: BTreeMap<i64, T>,
}

/// Go `diffRuleConfigs`.
pub fn diff_rule_configs(current: Option<&BTreeMap<i64, Rule>>, desired: &[Rule]) -> ConfigDiff<Rule> {
    diff_configs(current, desired, |r| r.id, same_userspace_rule_config)
}

/// The shared body of Go `diffRuleConfigs`/`diffRangeConfigs`.
pub fn diff_configs<T: Clone>(current: Option<&BTreeMap<i64, T>>, desired: &[T], id: impl Fn(&T) -> i64, same: impl Fn(&T, &T) -> bool) -> ConfigDiff<T> {
    let desired_map: BTreeMap<i64, T> = desired.iter().map(|item| (id(item), item.clone())).collect();
    let mut keep_ids = BTreeSet::new();
    let mut stop_ids = Vec::new();
    for (item_id, current_item) in current.into_iter().flatten() {
        match desired_map.get(item_id) {
            Some(next) if same(current_item, next) => {
                keep_ids.insert(*item_id);
            }
            _ => stop_ids.push(*item_id),
        }
    }
    let start = desired.iter().filter(|item| !keep_ids.contains(&id(item))).cloned().collect();
    stop_ids.sort_unstable();
    ConfigDiff { keep_ids, start, stop_ids, desired: desired_map }
}

/// Go `retryUnavailableRuleBindings`: a kept rule whose binding still has
/// a group is repaired in place; one without (never bound) starts again.
pub fn retry_unavailable_rule_bindings(keep_ids: &mut BTreeSet<i64>, mut start: Vec<Rule>, mut stop_ids: Vec<i64>, desired: &[Rule], bindings: &BTreeMap<i64, Arc<RuleBinding>>) -> (Vec<Rule>, Vec<i64>) {
    for rule in desired {
        if !keep_ids.contains(&rule.id) {
            continue;
        }
        let binding = bindings.get(&rule.id);
        if let Some(group) = binding.and_then(|b| b.group.as_ref()) {
            group.repair();
            continue;
        }
        keep_ids.remove(&rule.id);
        start.push(rule.clone());
        if binding.is_some() {
            stop_ids.push(rule.id);
        }
    }
    (start, stop_ids)
}

// ---- listeners and relays ----

/// Go `listenTCP(ctx, rule)`.
pub fn listen_tcp(rule: &Rule) -> Result<std::net::TcpListener> {
    let addr = join_host_port(&rule.in_ip, &rule.in_port.to_string());
    let control = control_bind_to_device(&rule.in_interface);
    go_listen_tcp(tcp_listen_network_for_ip(&rule.in_ip), &addr, control.as_ref()).map_err(|err| anyhow!("tcp listen {addr}: {err:#}"))
}

/// The local address of a listener as Go prints it in accept errors.
fn listener_addr_text(addr: std::io::Result<SocketAddr>) -> String {
    match addr {
        Ok(addr) => veer_sys::socketio::udp_addr_string(&addr),
        Err(_) => String::new(),
    }
}

/// Go's "use of closed network connection" (`net.ErrClosed`).
fn closed_connection_error() -> std::io::Error {
    std::io::Error::other("use of closed network connection")
}

/// Go `serveTCP`: accepts until the group is stopped (`Ok`) or the
/// listener fails or is closed (`Err` with Go's accept error text). Each
/// session takes one unit of the TCP budget; over budget it is closed at
/// once and counted rejected.
pub async fn serve_tcp(ctx: &Ctx, closer: &Ctx, ln: std::net::TcpListener, rule: Arc<Rule>, stats: Option<Arc<RuleStats>>) -> Result<(), String> {
    let network = tcp_listen_network_for_ip(&rule.in_ip);
    let ln = TcpListener::from_std(ln).map_err(|err| format!("accept {network}: {}", veer_gocompat::os::io_text(&err)))?;
    let local = listener_addr_text(ln.local_addr());
    let target = Arc::new(join_host_port(&rule.out_ip, &rule.out_port.to_string()));
    loop {
        let accepted = accept_userspace_tcp(ctx, || async {
            tokio::select! {
                biased;
                _ = closer.done() => Err(closed_connection_error()),
                accepted = ln.accept() => accepted,
            }
        })
        .await;
        let (src, peer) = match accepted {
            Ok(conn) => conn,
            Err(AcceptError::Canceled(_)) => return Ok(()),
            Err(AcceptError::Failed(_)) if ctx.is_done() => return Ok(()),
            Err(AcceptError::Failed(err)) => return Err(format!("accept {network} {local}: {}", veer_gocompat::os::io_text(&err))),
        };
        let Some(permit) = TcpBudgetPermit::try_acquire() else {
            drop(src);
            inc(&stats, |s| &s.rejected_conns, 1);
            continue;
        };
        set_go_tcp_conn_options(&src);
        let (ctx, rule, stats, target) = (ctx.clone(), rule.clone(), stats.clone(), target.clone());
        tokio::spawn(async move {
            let _permit = permit;
            handle_tcp_conn(&ctx, src, peer, &target, &rule.out_interface, &rule.out_source_ip, rule.transparent, stats).await;
        });
    }
}

#[allow(clippy::too_many_arguments)]
/// Go `handleTCPConn`: dials the backend (10 s; transparent from the
/// client's address, or from `out_source_ip`/`out_iface`) and relays.
pub async fn handle_tcp_conn(ctx: &Ctx, src: TcpStream, peer: SocketAddr, target: &str, out_iface: &str, out_source_ip: &str, transparent: bool, stats: Option<Arc<RuleStats>>) {
    let mut dialer = Dialer::default();
    let network = if transparent {
        let (client, backend, out_iface) = (peer.ip(), target.to_string(), out_iface.to_string());
        let configured = tokio::task::spawn_blocking(move || {
            let mut dialer = Dialer::default();
            configure_transparent_tcp_dialer(&mut dialer, &client, &backend, &out_iface).map(|network| (dialer, network))
        })
        .await
        .map_err(|err| anyhow!("{err}"))
        .and_then(|r| r);
        match configured {
            Ok((configured, network)) => {
                dialer = configured;
                network
            }
            Err(err) => {
                inc(&stats, |s| &s.rejected_conns, 1);
                log::printf!("tcp dial {target}: {err:#}");
                return;
            }
        }
    } else {
        if let Err(err) = configure_outbound_tcp_dialer(&mut dialer, out_iface, out_source_ip) {
            inc(&stats, |s| &s.rejected_conns, 1);
            log::printf!("tcp dial {target}: {err:#}");
            return;
        }
        "tcp"
    };
    let dst = match go_dial_tcp(ctx, &dialer, network, target, USERSPACE_TCP_DIAL_TIMEOUT).await {
        Ok(dst) => dst,
        Err(err) => {
            inc(&stats, |s| &s.rejected_conns, 1);
            log::printf!("tcp dial {target}: {err:#}");
            return;
        }
    };
    inc(&stats, |s| &s.total_conns, 1);
    inc(&stats, |s| &s.active_conns, 1);
    let counters = stats.as_deref();
    proxy_tcp_bidirectional(&dst, &src, &[], counters.map(|s| &s.bytes_in), counters.map(|s| &s.bytes_out)).await;
    inc(&stats, |s| &s.active_conns, -1);
}

/// A UDP listener and what its replies need (Go's `*net.UDPConn` with its
/// cached local address).
#[derive(Debug)]
pub struct UdpListener {
    pub socket: std::net::UdpSocket,
    pub info: ReplySocketInfo,
}

/// Go `listenUDP(ctx, rule)`: bound, with packet info enabled (a failure
/// fails the endpoint) and 4 MiB buffers (best effort).
pub fn listen_udp(rule: &Rule) -> Result<UdpListener> {
    let addr = join_host_port(&rule.in_ip, &rule.in_port.to_string());
    let control = control_bind_to_device(&rule.in_interface);
    let socket = go_listen_udp(udp_listen_network_for_ip(&rule.in_ip), &addr, control.as_ref()).map_err(|err| anyhow!("udp listen {addr}: {err:#}"))?;
    let info = enable_udp_reply_packet_info(&socket).map_err(|err| anyhow!("udp listen {addr} enable packet info: {err:#}"))?;
    let _ = configure_udp_conn_buffers(&socket);
    Ok(UdpListener { socket, info })
}

/// Go's `net.ResolveUDPAddr("udp", JoinHostPort(rule.OutIP, rule.OutPort))`
/// (literals only; the error is Go's text).
pub fn resolve_udp_target(rule: &Rule) -> Result<SocketAddr, String> {
    let addr = join_host_port(&rule.out_ip, &rule.out_port.to_string());
    let resolved = resolve_literal_addr(&addr).map_err(|err| format!("{err:#}"))?;
    let ip = resolved.ip.unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
    Ok(SocketAddr::new(veer_sys::goip::canonical(&ip), resolved.port))
}

/// Go `dialTransparentUDP(localIP, outIface, targetAddr)`: the backend
/// side of a transparent UDP forward for the client at `local_ip` (see
/// [`plan_userspace_transparent_dial`]). Blocks on the plan's lookups.
pub fn dial_transparent_udp(local_ip: &std::net::IpAddr, out_iface: &str, target: &SocketAddr) -> Result<std::net::UdpSocket> {
    let ip4 = veer_sys::goip::canonical(local_ip);
    let plan = plan_userspace_transparent_dial(Some(&ip4), Some(&target.ip()), out_iface);
    if !plan.transparent {
        let socket = dial_outbound_udp(target, &plan.bind_iface, "")?;
        socket.set_nonblocking(true)?;
        return Ok(socket);
    }
    let dialer = Dialer { local_addr: Some(SocketAddr::new(ip4, 0)), control: crate::runtime_support::control_transparent(Some(ip4), &plan.bind_iface) };
    let socket = go_dial_udp(&dialer, "udp4", target)?;
    let _ = configure_udp_conn_buffers(&socket);
    Ok(socket)
}

struct NatEntry {
    id: u64,
    conn: Arc<UdpSocket>,
    last_active: Instant,
    closed: Ctx,
}

struct NatTable {
    entries: Mutex<HashMap<String, NatEntry>>,
    stats: Option<Arc<RuleStats>>,
}

impl NatTable {
    /// Go `removeEntryLocked(key, expected)`.
    fn remove(&self, key: &str, expected: Option<u64>) {
        let mut entries = self.entries.lock();
        let Some(entry) = entries.get(key) else { return };
        if expected.is_some_and(|id| entry.id != id) {
            return;
        }
        let entry = entries.remove(key).expect("present");
        inc(&self.stats, |s| &s.nat_table_size, -1);
        USERSPACE_UDP_NAT_BUDGET.release();
        entry.closed.cancel();
    }

    /// Go `cleanupStaleEntries`.
    fn cleanup(&self, now: Instant) {
        let stale: Vec<(String, u64)> = self
            .entries
            .lock()
            .iter()
            .filter(|(_, e)| now.saturating_duration_since(e.last_active) > UDP_NAT_IDLE_TIMEOUT)
            .map(|(k, e)| (k.clone(), e.id))
            .collect();
        for (key, id) in stale {
            self.remove(&key, Some(id));
        }
    }

    fn touch(&self, key: &str) {
        if let Some(e) = self.entries.lock().get_mut(key) {
            e.last_active = Instant::now();
        }
    }
}

static NEXT_NAT_ENTRY: AtomicU64 = AtomicU64::new(1);

/// Go `serveUDP`: one connected backend socket per client endpoint (the
/// source address, the local address it reached and the interface), NAT
/// budget per process, sessions idle after 120 s (scan every 30 s; the
/// reply reader also ends a session after 120 s without a backend packet).
pub async fn serve_udp(ctx: &Ctx, closer: &Ctx, pc: UdpListener, rule: Arc<Rule>, stats: Option<Arc<RuleStats>>) -> Result<(), String> {
    let target = resolve_udp_target(&rule)?;
    let network = udp_listen_network_for_ip(&rule.in_ip);
    let info = pc.info;
    let pc = Arc::new(UdpSocket::from_std(pc.socket).map_err(|err| format!("read {network}: {}", veer_gocompat::os::io_text(&err)))?);
    let local = listener_addr_text(pc.local_addr());
    let table = Arc::new(NatTable { entries: Mutex::new(HashMap::new()), stats: stats.clone() });
    let mut readers = tokio::task::JoinSet::new();
    let mut buf = vec![0u8; UDP_PACKET_BUFFER_SIZE];
    let mut oob = vec![0u8; udp_reply_packet_info_buffer_size()];
    let mut next_cleanup = tokio::time::Instant::now() + UDP_CLEANUP_INTERVAL;
    let result = loop {
        let read = tokio::select! {
            biased;
            _ = ctx.done() => break Ok(()),
            _ = closer.done() => break Err(format!("read {network} {local}: use of closed network connection")),
            _ = tokio::time::sleep_until(next_cleanup) => {
                table.cleanup(Instant::now());
                next_cleanup = tokio::time::Instant::now() + UDP_CLEANUP_INTERVAL;
                continue;
            }
            read = pc.async_io(Interest::READABLE, || read_udp_with_reply_info(&*pc, &info, &mut buf, &mut oob)) => read,
        };
        let now = Instant::now();
        let (n, src, reply) = match read {
            Ok(read) => read,
            Err(_) if ctx.is_done() => break Ok(()),
            Err(err) => break Err(format!("read {network} {local}: {}", veer_gocompat::os::io_text(&err))),
        };
        if tokio::time::Instant::now() >= next_cleanup {
            table.cleanup(now);
            next_cleanup = tokio::time::Instant::now() + UDP_CLEANUP_INTERVAL;
        }
        if n > 0 {
            inc(&stats, |s| &s.bytes_in, n as i64);
        }
        let key = udp_reply_key(Some(&src), &reply);
        let existing = {
            let mut entries = table.entries.lock();
            entries.get_mut(&key).map(|e| {
                e.last_active = now;
                (e.id, e.conn.clone())
            })
        };
        let (entry_id, conn) = match existing {
            Some(found) => found,
            None => {
                if !USERSPACE_UDP_NAT_BUDGET.try_acquire() {
                    inc(&stats, |s| &s.rejected_conns, 1);
                    continue;
                }
                let dialed = if rule.transparent {
                    let (client, out_iface) = (src.ip(), rule.out_interface.clone());
                    tokio::task::spawn_blocking(move || dial_transparent_udp(&client, &out_iface, &target)).await.map_err(|err| anyhow!("{err}")).and_then(|r| r)
                } else {
                    dial_outbound_udp(&target, &rule.out_interface, &rule.out_source_ip).and_then(|s| {
                        s.set_nonblocking(true)?;
                        Ok(s)
                    })
                };
                let out = match dialed.and_then(|s| UdpSocket::from_std(s).map_err(anyhow::Error::from)) {
                    Ok(out) => Arc::new(out),
                    Err(err) => {
                        USERSPACE_UDP_NAT_BUDGET.release();
                        inc(&stats, |s| &s.rejected_conns, 1);
                        log::printf!("udp dial: {err:#}");
                        continue;
                    }
                };
                // A JoinSet keeps every finished task until it is joined:
                // reap the ended sessions before adding one, so the set
                // stays the size of the live NAT table.
                while readers.try_join_next().is_some() {}
                let id = NEXT_NAT_ENTRY.fetch_add(1, Ordering::Relaxed);
                let closed = Ctx::background();
                table.entries.lock().insert(key.clone(), NatEntry { id, conn: out.clone(), last_active: now, closed: closed.clone() });
                inc(&stats, |s| &s.total_conns, 1);
                inc(&stats, |s| &s.nat_table_size, 1);
                let (table, pc, reader_out, key, stats) = (table.clone(), pc.clone(), out.clone(), key.clone(), stats.clone());
                let rule_id = rule.id;
                readers.spawn(async move {
                    let out = reader_out;
                    let mut ret = vec![0u8; UDP_PACKET_BUFFER_SIZE];
                    loop {
                        let read = tokio::select! {
                            _ = closed.done() => return,
                            read = tokio::time::timeout(UDP_NAT_IDLE_TIMEOUT, out.recv(&mut ret)) => read,
                        };
                        let rn = match read {
                            Ok(Ok(rn)) => rn,
                            _ => {
                                table.remove(&key, Some(id));
                                return;
                            }
                        };
                        if rn > 0 {
                            inc(&stats, |s| &s.bytes_out, rn as i64);
                        }
                        let written = pc.async_io(Interest::WRITABLE, || write_udp_with_reply_info(&*pc, &info, &ret[..rn], &src, &reply)).await;
                        if let Err(err) = written {
                            log::printf!("rule {rule_id}: udp reply write: {}", veer_gocompat::os::io_text(&err));
                            table.remove(&key, Some(id));
                            return;
                        }
                        table.touch(&key);
                    }
                });
                (id, out)
            }
        };
        if let Err(err) = conn.send(&buf[..n]).await {
            inc(&stats, |s| &s.rejected_conns, 1);
            log::printf!("rule {}: udp backend write: {}", rule.id, veer_gocompat::os::io_text(&err));
            table.remove(&key, Some(entry_id));
        }
    };
    let keys: Vec<String> = table.entries.lock().keys().cloned().collect();
    for key in keys {
        table.remove(&key, None);
    }
    readers.shutdown().await;
    result
}

// ---- the process ----

/// Builds the runtime of a worker process (Go's runtime: one thread per
/// CPU) after raising the open file limit, and runs `main` on it.
pub fn run_worker_runtime<F: std::future::Future<Output = ()>>(main: F) {
    crate::userspace_limits::raise_open_file_limit();
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(err) => log::fatalf!("worker runtime: {err}"),
    };
    runtime.block_on(main);
    runtime.shutdown_timeout(Duration::from_secs(1));
}

/// Go `runWorker(workerIndex, sockPath)`: the rule worker process. Returns
/// on SIGINT/SIGTERM or a `stop` message (exit 0); exits 0 itself once a
/// binary upgrade drained.
pub fn run_worker(worker_index: i64, sock_path: &str) {
    let dialer = ipc::UnixSocketDialer(sock_path.to_string());
    let hash = compute_binary_hash();
    run_worker_runtime(async move {
        let ctx = ipc::signal_context();
        engine::run_userspace_worker::<engine::RuleWorkerKind>(ctx, worker_index, hash, &dialer, engine::ExitOnDrain).await;
    });
}

/// The status line of a rule worker (Go `sendStatus` in runWorker).
pub fn rule_status_message(generation: u64, status: &str, error: &str, failed_ids: Vec<i64>, rule_errors: BTreeMap<i64, String>) -> IPCMessage {
    IPCMessage {
        r#type: "status".into(),
        generation,
        status: status.into(),
        error: error.into(),
        failed_rule_ids: veer_gocompat::json::GoSlice::appended(failed_ids),
        rule_errors: rule_errors.into(),
        ..Default::default()
    }
}

/// Functions of other groups' files the workers use.
pub mod pending {
    use sha2::{Digest, Sha256};
    use veer_gocompat::log;

    use crate::model::Rule;

    /// RIIR-NEEDS(3d-1): procmgr.go `sameUserspaceRuleConfig` (faithful): the
    /// fields that make a listener; remark, tag, enabled and engine changes
    /// do not rebind.
    pub fn same_userspace_rule_config(a: &Rule, b: &Rule) -> bool {
        a.id == b.id
            && a.in_interface == b.in_interface
            && a.in_ip == b.in_ip
            && a.in_port == b.in_port
            && a.out_interface == b.out_interface
            && a.out_ip == b.out_ip
            && a.out_source_ip == b.out_source_ip
            && a.out_port == b.out_port
            && a.protocol == b.protocol
            && a.transparent == b.transparent
    }

    /// RIIR-NEEDS(coordinator): run.go `computeBinaryHash` (faithful; the
    /// daemon must hash the same way): lowercase hex SHA-256 of the
    /// executable (`os.Executable`, which drops a " (deleted)" suffix), ""
    /// when it cannot be read.
    pub fn compute_binary_hash() -> String {
        let exe = match std::env::current_exe() {
            Ok(exe) => exe,
            Err(err) => {
                log::printf!("compute binary hash: get executable: {}", veer_gocompat::os::io_text(&err));
                return String::new();
            }
        };
        let mut path = exe.to_string_lossy().into_owned();
        if let Some(stripped) = path.strip_suffix(" (deleted)") {
            path = stripped.to_string();
        }
        let mut file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(err) => {
                log::printf!("compute binary hash: open executable: {}", veer_gocompat::os::path_error("open", &path, &err));
                return String::new();
            }
        };
        let mut hasher = Sha256::new();
        if let Err(err) = std::io::copy(&mut file, &mut hasher) {
            log::printf!("compute binary hash: read executable: {}", veer_gocompat::os::path_error("read", &path, &err));
            return String::new();
        }
        hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

#[cfg(test)]
pub(crate) mod tests;
