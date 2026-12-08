//! Port of internal/app/plugin_control_socket_other.go: persistent plugin
//! sockets are Linux-only.

use anyhow::{anyhow, Result};

use crate::plugin_control_socket::{
    PluginControlDeadlineListener, PluginControlPacketConn, PluginControlSocketConn, PluginControlSocketListenRequest, PluginControlSocketOpenRequest,
    PluginControlSocketTransport,
};

const UNSUPPORTED: &str = "persistent plugin sockets are supported only on linux";

/// Go `unsupportedPluginControlSocketTransport`.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedPluginControlSocketTransport;

impl PluginControlSocketTransport for UnsupportedPluginControlSocketTransport {
    fn dial(&self, _req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn listen(&self, _req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlDeadlineListener>> {
        Err(anyhow!(UNSUPPORTED))
    }

    fn listen_packet(&self, _req: &PluginControlSocketListenRequest) -> Result<Box<dyn PluginControlPacketConn>> {
        Err(anyhow!(UNSUPPORTED))
    }
}
