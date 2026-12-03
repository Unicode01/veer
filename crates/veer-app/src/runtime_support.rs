//! Port of internal/app/runtime_support.go: the app's names for the socket,
//! IPC, process and transparent-routing helpers of internal/{socketio,
//! ipcsec,procrun,tproxysetup,managednet} (veer-sys, veer-managednet).
//!
//! `ensure_transparent_routing`/`cleanup_transparent_routing` run `ip`
//! commands and block; call them through `spawn_blocking` from async code.
//! The UDP reply calls take the socket's `ReplySocketInfo` (read once by
//! `enable_udp_reply_packet_info`), which Go kept inside its `UDPConn`.

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::process::Command;
use std::sync::Arc;

use anyhow::Result;
use veer_sys::socketio::{self, AsSock, ControlFn, Dialer, ReplySocketInfo};

use crate::gosync::RwLock;
use crate::listener_set::UDP_SOCKET_BUFFER_SIZE;
use crate::model::{ManagedNetwork, ManagedNetworkReservation};
use pending::{to_managed_net_managed_network_reservations, to_managed_net_managed_networks};

pub use veer_sys::ipcsec::IpcListener;

/// Go `udpReplyInfo` (`socketio.ReplyInfo`).
pub type UdpReplyInfo = socketio::ReplyInfo;

/// The source of [`transparent_routing_last_error`] (Go
/// `transparentRoutingLastErrorProvider`, `tproxysetup.LastError` unless a
/// test replaced it); `None` reports no error.
pub type TransparentRoutingLastErrorProvider = Arc<dyn Fn() -> Option<String> + Send + Sync>;

static TRANSPARENT_ROUTING_LAST_ERROR_PROVIDER: RwLock<Option<TransparentRoutingLastErrorProvider>> = RwLock::new(None);

/// Replaces (or with `None` restores) the provider behind
/// [`transparent_routing_last_error`]. Process-wide, like the Go variable.
pub fn set_transparent_routing_last_error_provider(provider: Option<TransparentRoutingLastErrorProvider>) {
    *TRANSPARENT_ROUTING_LAST_ERROR_PROVIDER.write() = provider;
}

pub fn control_transparent(client_ip: Option<IpAddr>, out_iface: &str) -> Option<ControlFn> {
    socketio::control_transparent(client_ip, out_iface)
}

pub fn can_skip_managed_network_addr_reload(managed_networks: &[ManagedNetwork], reservations: &[ManagedNetworkReservation]) -> bool {
    veer_managednet::can_skip_addr_reload(
        &to_managed_net_managed_networks(managed_networks),
        &to_managed_net_managed_network_reservations(reservations),
    )
}

/// Go `setSysProcAttr`; for a tokio command pass `cmd.as_std_mut()`.
pub fn set_sys_proc_attr(cmd: &mut Command) {
    veer_sys::procrun::set_sys_proc_attr(cmd)
}

pub fn ensure_transparent_routing() {
    if let Err(err) = veer_sys::tproxysetup::ensure_routing() {
        veer_gocompat::log::printf!("transparent routing setup failed: {err:#}");
    }
}

pub fn cleanup_transparent_routing() {
    if let Err(err) = veer_sys::tproxysetup::cleanup_routing() {
        veer_gocompat::log::printf!("transparent routing cleanup failed: {err:#}");
    }
}

/// Go `transparentRoutingLastError`: the last routing setup error, "" when
/// there is none.
pub fn transparent_routing_last_error() -> String {
    let provider = TRANSPARENT_ROUTING_LAST_ERROR_PROVIDER.read().clone();
    let last = match provider {
        Some(provider) => provider(),
        None => veer_sys::tproxysetup::last_error(),
    };
    last.unwrap_or_default()
}

/// Go `prepareSecureIPCListener`: the worker control socket and its path.
/// Convert the listener with `tokio::net::UnixListener::from_std` after
/// `set_nonblocking(true)`.
pub fn prepare_secure_ipc_listener(exe_path: &str) -> Result<(IpcListener, String)> {
    veer_sys::ipcsec::prepare_secure_ipc_listener(exe_path)
}

pub fn cleanup_secure_ipc_listener(sock_path: &str) {
    veer_sys::ipcsec::cleanup_secure_ipc_listener(sock_path)
}

#[cfg(target_os = "linux")]
pub fn validate_ipc_peer_process<S: std::os::fd::AsFd>(conn: &S, expected_pid: i64) -> Result<()> {
    veer_sys::ipcsec::validate_ipc_peer_process(conn, expected_pid)
}

#[cfg(not(target_os = "linux"))]
pub fn validate_ipc_peer_process<S>(conn: &S, expected_pid: i64) -> Result<()> {
    veer_sys::ipcsec::validate_ipc_peer_process(conn, expected_pid)
}

/// The process at the other end of a control connection.
#[cfg(target_os = "linux")]
pub fn ipc_peer_pid<S: std::os::fd::AsFd>(conn: &S) -> Result<i64> {
    veer_sys::ipcsec::ipc_peer_pid(conn)
}

pub fn udp_reply_key(src: Option<&SocketAddr>, reply: &UdpReplyInfo) -> String {
    socketio::reply_key(src, reply)
}

pub fn control_bind_to_device(iface: &str) -> Option<ControlFn> {
    socketio::control_bind_to_device(iface)
}

pub fn configure_outbound_tcp_dialer(dialer: &mut Dialer, out_iface: &str, source_ip: &str) -> Result<()> {
    socketio::configure_outbound_tcp_dialer(dialer, out_iface, source_ip)
}

pub fn dial_outbound_udp(target_addr: &SocketAddr, out_iface: &str, source_ip: &str) -> Result<UdpSocket> {
    socketio::dial_outbound_udp(target_addr, out_iface, source_ip, UDP_SOCKET_BUFFER_SIZE as i64)
}

pub fn configure_udp_conn_buffers<S: AsSock>(conn: &S) -> io::Result<()> {
    socketio::configure_udp_conn_buffers(conn, UDP_SOCKET_BUFFER_SIZE as i64)
}

pub fn enable_udp_reply_packet_info<S: AsSock>(conn: &S) -> Result<ReplySocketInfo> {
    socketio::enable_udp_reply_packet_info(conn)
}

pub fn udp_reply_packet_info_buffer_size() -> usize {
    socketio::udp_reply_packet_info_buffer_size()
}

pub fn read_udp_with_reply_info<S: AsSock>(
    conn: &S,
    local: &ReplySocketInfo,
    payload: &mut [u8],
    oob: &mut [u8],
) -> io::Result<(usize, SocketAddr, UdpReplyInfo)> {
    socketio::read_udp_with_reply_info(conn, local, payload, oob)
}

pub fn write_udp_with_reply_info<S: AsSock>(
    conn: &S,
    local: &ReplySocketInfo,
    payload: &[u8],
    dst: &SocketAddr,
    info: &UdpReplyInfo,
) -> io::Result<usize> {
    socketio::write_udp_with_reply_info(conn, local, payload, dst, info)
}

/// Functions of later groups this module calls; the coordinator replaces
/// these stubs with the real ports at merge.
pub(crate) mod pending {
    pub use crate::managed_network_support::{to_managed_net_managed_network_reservations, to_managed_net_managed_networks};
}

/// Serializes the tests that replace the transparent routing error provider
/// (it is process-wide).
#[cfg(test)]
pub static TRANSPARENT_ERROR_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transparent_routing_last_error_reads_the_provider() {
        let _serial = TRANSPARENT_ERROR_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_transparent_routing_last_error_provider(Some(Arc::new(|| Some("ip rule add failed".to_string()))));
        assert_eq!(transparent_routing_last_error(), "ip rule add failed");
        set_transparent_routing_last_error_provider(Some(Arc::new(|| None)));
        assert_eq!(transparent_routing_last_error(), "");
        set_transparent_routing_last_error_provider(None);
    }

    // TestConfigureOutboundTCPDialerAcceptsIPv6SourceIP
    // (ipv6_userspace_support_test.go).
    #[test]
    fn configure_outbound_tcp_dialer_accepts_ipv6_source_ip() {
        let mut dialer = Dialer::default();
        configure_outbound_tcp_dialer(&mut dialer, "", "2001:db8::2").unwrap();
        let addr = dialer.local_addr.expect("LocalAddr set");
        assert_eq!(addr.ip().to_string(), "2001:db8::2");
        assert_eq!(addr.port(), 0);
    }

    #[test]
    fn udp_reply_key_without_source_is_empty() {
        assert_eq!(udp_reply_key(None, &UdpReplyInfo::default()), "");
        let src: SocketAddr = "192.0.2.1:5353".parse().unwrap();
        assert_eq!(udp_reply_key(Some(&src), &UdpReplyInfo::default()), "192.0.2.1:5353|");
    }
}
