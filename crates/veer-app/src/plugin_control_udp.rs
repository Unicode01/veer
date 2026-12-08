//! Port of internal/app/plugin_control_udp.go and plugin_control_udp_other.go:
//! the one-shot datagram transport of `net.udp.{send,recv,exchange}`, its
//! requests, results and limits. The host methods are
//! plugin_control_runtime.go's (methods.rs); native plugins normally get
//! these calls served by the plugin worker (sdk/native/worker/src/local/udp.rs),
//! which matches this behaviour.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, Result};

/// Go `pluginControlUDPMaxPayloadBytes`.
pub const PLUGIN_CONTROL_UDP_MAX_PAYLOAD_BYTES: usize = 64 << 10;
/// Go `pluginControlUDPDefaultTimeout`.
pub const PLUGIN_CONTROL_UDP_DEFAULT_TIMEOUT: Duration = Duration::from_millis(1000);
/// Go `pluginControlUDPMaxTimeout`.
pub const PLUGIN_CONTROL_UDP_MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Go `errPluginControlUDPTimeout`.
#[derive(Debug, Clone, Copy)]
pub struct PluginControlUDPTimeout;

impl std::fmt::Display for PluginControlUDPTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("udp receive timed out")
    }
}

impl std::error::Error for PluginControlUDPTimeout {}

/// `errors.Is(err, errPluginControlUDPTimeout)`.
pub fn is_plugin_control_udp_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<PluginControlUDPTimeout>().is_some())
}

/// Go `pluginControlUDPTransport`.
pub trait PluginControlUDPTransport: Send + Sync {
    /// Go's `pluginWorkerReplaceable` assertion (plugin_native_worker.go):
    /// true only for the plain system transport, whose methods the plugin
    /// worker may then serve itself.
    fn worker_can_replace(&self) -> bool {
        false
    }
    fn send(&self, req: &PluginControlUDPSendRequest) -> Result<PluginControlUDPResult>;
    fn recv(&self, req: &PluginControlUDPRecvRequest) -> Result<PluginControlUDPDatagram>;
    fn exchange(&self, req: &PluginControlUDPExchangeRequest) -> Result<PluginControlUDPDatagram>;
}

/// Go `pluginControlUDPSendRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPSendRequest {
    pub namespace: String,
    pub interface: String,
    pub local_ip: Option<IpAddr>,
    pub local_port: i64,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: i64,
    pub payload: Vec<u8>,
    pub timeout: Duration,
}

/// Go `pluginControlUDPRecvRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPRecvRequest {
    pub namespace: String,
    pub interface: String,
    pub local_ip: Option<IpAddr>,
    pub local_port: i64,
    pub remote_ip: Option<IpAddr>,
    pub remote_port: i64,
    pub has_remote_filter: bool,
    pub timeout: Duration,
    pub max_bytes: i64,
}

/// Go `pluginControlUDPExchangeRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPExchangeRequest {
    pub send: PluginControlUDPSendRequest,
    pub recv: PluginControlUDPRecvRequest,
}

/// Go `pluginControlUDPResult`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPResult {
    pub namespace: String,
    pub interface: String,
    pub local_addr: Option<PluginControlUDPAddr>,
    pub remote_addr: Option<PluginControlUDPAddr>,
    pub bytes: i64,
}

/// Go `pluginControlUDPDatagram`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlUDPDatagram {
    pub namespace: String,
    pub interface: String,
    pub local_addr: Option<PluginControlUDPAddr>,
    pub remote_addr: Option<PluginControlUDPAddr>,
    pub payload: Vec<u8>,
}

/// Go `net.UDPAddr` as the UDP transport reports it: the IP may be nil,
/// which Go prints as `<nil>` and `:port`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginControlUDPAddr {
    pub ip: Option<IpAddr>,
    pub port: i64,
    pub zone: String,
}

impl PluginControlUDPAddr {
    pub fn new(ip: Option<IpAddr>, port: i64) -> Self {
        Self { ip, port, zone: String::new() }
    }

    /// Go `net.IP.String()` of the address's IP.
    pub fn ip_string(&self) -> String {
        match &self.ip {
            Some(ip) => veer_sys::goip::ip_string(ip),
            None => "<nil>".to_string(),
        }
    }
}

impl From<SocketAddr> for PluginControlUDPAddr {
    /// The address of a socket of the kernel. The scope of a link-local
    /// IPv6 address is left out, as the plugin worker leaves it out (Go
    /// printed the interface name).
    fn from(addr: SocketAddr) -> Self {
        Self::new(Some(addr.ip()), addr.port() as i64)
    }
}

/// Go `(*net.UDPAddr).String()`.
pub fn go_udp_addr_string(addr: &PluginControlUDPAddr) -> String {
    let mut ip = match &addr.ip {
        Some(ip) => veer_sys::goip::ip_string(ip),
        None => String::new(),
    };
    if !addr.zone.is_empty() {
        ip = format!("{ip}%{}", addr.zone);
    }
    if ip.contains(':') {
        format!("[{ip}]:{}", addr.port)
    } else {
        format!("{ip}:{}", addr.port)
    }
}

/// Go `pluginControlUDPNetwork`: udp6 when either address is IPv6.
pub fn plugin_control_udp_network(local_ip: Option<&IpAddr>, remote_ip: Option<&IpAddr>) -> &'static str {
    let v6 = |ip: Option<&IpAddr>| ip.is_some_and(|ip| veer_sys::goip::to4(ip).is_none());
    if v6(remote_ip) || v6(local_ip) {
        "udp6"
    } else {
        "udp4"
    }
}

/// Go `pluginControlUDPRemoteMatches`: the datagram's source against the
/// filter (an unset IP or port matches any).
pub fn plugin_control_udp_remote_matches(addr: Option<&PluginControlUDPAddr>, ip: Option<&IpAddr>, port: i64) -> bool {
    let Some(addr) = addr else { return false };
    if let Some(ip) = ip {
        if !addr.ip.as_ref().is_some_and(|addr_ip| veer_sys::goip::ip_equal(addr_ip, ip)) {
            return false;
        }
    }
    if port > 0 && addr.port != port {
        return false;
    }
    true
}

/// Go `newPluginControlUDPTransport`.
#[cfg(target_os = "linux")]
pub fn new_plugin_control_udp_transport() -> std::sync::Arc<dyn PluginControlUDPTransport> {
    std::sync::Arc::new(crate::plugin_control_udp_linux::LinuxPluginControlUDPTransport)
}

/// Go `newPluginControlUDPTransport`.
#[cfg(not(target_os = "linux"))]
pub fn new_plugin_control_udp_transport() -> std::sync::Arc<dyn PluginControlUDPTransport> {
    std::sync::Arc::new(UnsupportedPluginControlUDPTransport)
}

/// Go `unsupportedPluginControlUDPTransport` (plugin_control_udp_other.go).
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedPluginControlUDPTransport;

impl PluginControlUDPTransport for UnsupportedPluginControlUDPTransport {
    fn send(&self, _req: &PluginControlUDPSendRequest) -> Result<PluginControlUDPResult> {
        Err(anyhow!("net.udp is supported only on linux"))
    }

    fn recv(&self, _req: &PluginControlUDPRecvRequest) -> Result<PluginControlUDPDatagram> {
        Err(anyhow!("net.udp is supported only on linux"))
    }

    fn exchange(&self, _req: &PluginControlUDPExchangeRequest) -> Result<PluginControlUDPDatagram> {
        Err(anyhow!("net.udp is supported only on linux"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks_and_filters_follow_go() {
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        let v6: IpAddr = "::1".parse().unwrap();
        assert_eq!(plugin_control_udp_network(None, None), "udp4");
        assert_eq!(plugin_control_udp_network(Some(&v4), Some(&v6)), "udp6");
        let addr = PluginControlUDPAddr::new(Some(v4), 53);
        assert!(plugin_control_udp_remote_matches(Some(&addr), None, 0));
        assert!(plugin_control_udp_remote_matches(Some(&addr), Some(&"::ffff:127.0.0.1".parse().unwrap()), 53));
        assert!(!plugin_control_udp_remote_matches(Some(&addr), Some(&v6), 0));
        assert!(!plugin_control_udp_remote_matches(Some(&addr), None, 54));
        assert!(!plugin_control_udp_remote_matches(None, None, 0));
        assert_eq!(go_udp_addr_string(&PluginControlUDPAddr::new(None, 9)), ":9");
        assert_eq!(go_udp_addr_string(&PluginControlUDPAddr::new(Some(v6), 9)), "[::1]:9");
    }
}
