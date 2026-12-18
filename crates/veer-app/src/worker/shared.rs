//! What the rule and range workers and the shared proxy have in common.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use veer_gocompat::log;
use veer_sys::socketio::{Dialer, ReplySocketInfo};

use super::gonet::go_dial_udp;
use crate::gocontext::Ctx;
use crate::runtime_support::{configure_udp_conn_buffers, dial_outbound_udp};
use crate::userspace_transparent_dial::plan_userspace_transparent_dial;

/// Go's TCP dial timeout of the relays.
pub const USERSPACE_TCP_DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Go `sortedInt64SetKeys`.
pub fn sorted_int64_set_keys(values: &BTreeSet<i64>) -> Vec<i64> {
    values.iter().copied().collect()
}

/// A UDP listener and what its replies need (Go's `*net.UDPConn` with its
/// cached local address).
#[derive(Debug)]
pub struct UdpListener {
    pub socket: std::net::UdpSocket,
    pub info: ReplySocketInfo,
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

/// Go's drain checkers ticked every 2 s from the start and did nothing until
/// an upgrade was pending. This waits for `pending` (signalled through
/// `started`) and returns a ticker on the same 2 s grid from the call, or
/// none once `ctx` ends.
pub(crate) async fn drain_ticker(ctx: &Ctx, pending: &AtomicBool, started: &tokio::sync::Notify) -> Option<tokio::time::Interval> {
    const EVERY: Duration = Duration::from_secs(2);
    let start = tokio::time::Instant::now();
    while !pending.load(Ordering::SeqCst) {
        tokio::select! {
            _ = ctx.done() => return None,
            _ = started.notified() => {}
        }
    }
    let ticks = start.elapsed().as_nanos() / EVERY.as_nanos() + 1;
    let first = start + EVERY * u32::try_from(ticks).unwrap_or(u32::MAX);
    let mut ticker = tokio::time::interval_at(first, EVERY);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    Some(ticker)
}
