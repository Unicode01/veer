//! Port of internal/app/plugin_control_l2.go and plugin_control_l2_other.go:
//! the raw ethernet frame transport of `net.l2.*` (PPPoE discovery and
//! sessions run through it), its requests, frames and limits. The host
//! methods are plugin_control_runtime.go's (methods.rs); native plugins
//! normally get these calls served by the plugin worker itself
//! (sdk/native/worker/src/local/l2.rs), which matches this behaviour.

use std::time::Duration;

use anyhow::{anyhow, Result};

/// Go `pluginControlL2MaxPayloadBytes`.
pub const PLUGIN_CONTROL_L2_MAX_PAYLOAD_BYTES: usize = 64 << 10;
/// Go `pluginControlL2DefaultTimeout`.
pub const PLUGIN_CONTROL_L2_DEFAULT_TIMEOUT: Duration = Duration::from_millis(100);
/// Go `pluginControlL2MaxTimeout`.
pub const PLUGIN_CONTROL_L2_MAX_TIMEOUT: Duration = Duration::from_secs(5);
/// Go `pluginControlL2MaxRecvFrames`.
pub const PLUGIN_CONTROL_L2_MAX_RECV_FRAMES: i64 = 64;

/// Go `errPluginControlL2Timeout`.
#[derive(Debug, Clone, Copy)]
pub struct PluginControlL2Timeout;

impl std::fmt::Display for PluginControlL2Timeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("raw l2 receive timed out")
    }
}

impl std::error::Error for PluginControlL2Timeout {}

/// `errors.Is(err, errPluginControlL2Timeout)`.
pub fn is_plugin_control_l2_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.downcast_ref::<PluginControlL2Timeout>().is_some())
}

/// Go `pluginControlL2Transport`.
pub trait PluginControlL2Transport: Send + Sync {
    /// Go's `pluginWorkerReplaceable` assertion (plugin_native_worker.go):
    /// true only for the plain system transport, whose methods the plugin
    /// worker may then serve itself.
    fn worker_can_replace(&self) -> bool {
        false
    }
    fn send(&self, req: &PluginControlL2SendRequest) -> Result<()>;
    fn recv(&self, req: &PluginControlL2RecvRequest) -> Result<PluginControlL2Frame>;
    fn recv_many(&self, req: &PluginControlL2RecvManyRequest) -> Result<Vec<PluginControlL2Frame>>;
    fn exchange(&self, req: &PluginControlL2ExchangeRequest) -> Result<PluginControlL2Frame>;
    fn exchange_many(&self, req: &PluginControlL2ExchangeManyRequest) -> Result<Vec<PluginControlL2Frame>>;
}

/// Go `pluginControlL2SendRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2SendRequest {
    pub namespace: String,
    pub interface: String,
    pub ether_type: u16,
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub has_src_mac: bool,
    pub payload: Vec<u8>,
}

/// Go `pluginControlL2RecvRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2RecvRequest {
    pub namespace: String,
    pub interface: String,
    pub ether_type: u16,
    pub timeout: Duration,
    pub max_bytes: i64,
    pub src_mac: [u8; 6],
    pub has_src_mac: bool,
    pub dst_mac: [u8; 6],
    pub has_dst_mac: bool,
    pub pppoe_code: u8,
    pub has_pppoe_code: bool,
    pub pppoe_session_id: u16,
    pub has_pppoe_session_id: bool,
}

/// Go `pluginControlL2ExchangeRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2ExchangeRequest {
    pub send: PluginControlL2SendRequest,
    pub recv: PluginControlL2RecvRequest,
}

/// Go `pluginControlL2ExchangeManyRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2ExchangeManyRequest {
    pub send: PluginControlL2SendRequest,
    pub recv: PluginControlL2RecvManyRequest,
}

/// Go `pluginControlL2RecvManyRequest`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2RecvManyRequest {
    pub recv: PluginControlL2RecvRequest,
    pub max_frames: i64,
    pub idle_timeout: Duration,
}

/// Go `pluginControlL2Frame`.
#[derive(Debug, Clone, Default)]
pub struct PluginControlL2Frame {
    pub namespace: String,
    pub interface: String,
    pub if_index: i64,
    pub ether_type: u16,
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub payload: Vec<u8>,
    pub frame: Vec<u8>,
}

/// Go `pluginControlL2FrameMatchesRecvFilters`: the destination, source
/// and PPPoE code/session filters of a receive.
pub fn plugin_control_l2_frame_matches_recv_filters(req: &PluginControlL2RecvRequest, frame: &[u8]) -> bool {
    if frame.len() < 14 {
        return false;
    }
    if req.has_dst_mac && frame[0..6] != req.dst_mac {
        return false;
    }
    if req.has_src_mac && frame[6..12] != req.src_mac {
        return false;
    }
    if req.has_pppoe_code || req.has_pppoe_session_id {
        if frame.len() < 20 {
            return false;
        }
        if req.ether_type != 0x8863 && req.ether_type != 0x8864 {
            return false;
        }
        let pppoe = &frame[14..];
        if req.has_pppoe_code && pppoe[1] != req.pppoe_code {
            return false;
        }
        if req.has_pppoe_session_id && u16::from_be_bytes([pppoe[2], pppoe[3]]) != req.pppoe_session_id {
            return false;
        }
    }
    true
}

/// Go `htons`.
pub fn htons(value: u16) -> u16 {
    value.rotate_left(8)
}

/// Go `newPluginControlL2Transport`.
#[cfg(target_os = "linux")]
pub fn new_plugin_control_l2_transport() -> std::sync::Arc<dyn PluginControlL2Transport> {
    std::sync::Arc::new(crate::plugin_control_l2_linux::LinuxPluginControlL2Transport)
}

/// Go `newPluginControlL2Transport`.
#[cfg(not(target_os = "linux"))]
pub fn new_plugin_control_l2_transport() -> std::sync::Arc<dyn PluginControlL2Transport> {
    std::sync::Arc::new(UnsupportedPluginControlL2Transport)
}

/// Go `unsupportedPluginControlL2Transport` (plugin_control_l2_other.go).
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedPluginControlL2Transport;

impl PluginControlL2Transport for UnsupportedPluginControlL2Transport {
    fn send(&self, _req: &PluginControlL2SendRequest) -> Result<()> {
        Err(anyhow!("raw l2 send is unsupported on this platform"))
    }

    fn recv(&self, _req: &PluginControlL2RecvRequest) -> Result<PluginControlL2Frame> {
        Err(anyhow!("raw l2 receive is unsupported on this platform"))
    }

    fn recv_many(&self, _req: &PluginControlL2RecvManyRequest) -> Result<Vec<PluginControlL2Frame>> {
        Err(anyhow!("raw l2 receive is unsupported on this platform"))
    }

    fn exchange(&self, _req: &PluginControlL2ExchangeRequest) -> Result<PluginControlL2Frame> {
        Err(anyhow!("raw l2 exchange is unsupported on this platform"))
    }

    fn exchange_many(&self, _req: &PluginControlL2ExchangeManyRequest) -> Result<Vec<PluginControlL2Frame>> {
        Err(anyhow!("raw l2 exchange is unsupported on this platform"))
    }
}

#[cfg(test)]
mod tests;
