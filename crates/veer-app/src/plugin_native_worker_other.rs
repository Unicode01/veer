//! Port of internal/app/plugin_native_worker_other.go: native plugin
//! workers need Linux; elsewhere every step reports
//! `errPluginNativeUnsupported`. The types exist so the pool and the
//! engine build everywhere; none of them can be made off Linux.

use std::io;
use std::process::ChildStderr;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;

use crate::model::Config;
use crate::plugin_native_protocol::PluginNativeConn;
use crate::plugin_native_worker::err_plugin_native_unsupported;

/// Never made off Linux.
pub enum PluginNativeMemfd {}

/// Never made off Linux.
pub enum PluginNativeFile {}

/// Never made off Linux.
pub enum PluginNativeSocket {}

impl PluginNativeConn for PluginNativeSocket {
    fn read(&self, _buf: &mut [u8], _deadline: Option<Instant>) -> io::Result<usize> {
        match *self {}
    }

    fn write_all(&self, _data: &[u8]) -> io::Result<()> {
        match *self {}
    }

    fn close(&self) {
        match *self {}
    }
}

/// Never made off Linux.
pub enum PluginNativeProcess {}

impl PluginNativeProcess {
    pub fn kill(&self) {
        match *self {}
    }

    pub fn set_reaped(&self) {
        match *self {}
    }

    pub fn pid(&self) -> i64 {
        match *self {}
    }
}

/// What a spawn would start (never made off Linux).
pub struct SpawnedPluginNativeWorker {
    pub process: Arc<PluginNativeProcess>,
    pub run: Box<dyn FnOnce() -> Option<String> + Send>,
    pub conn: Arc<PluginNativeSocket>,
    pub stderr: Option<ChildStderr>,
}

/// Go `spawnPluginNativeWorker`.
pub fn spawn_plugin_native_worker(_executable: &str, _group: &str, _cfg: Option<&Config>) -> Result<SpawnedPluginNativeWorker> {
    Err(err_plugin_native_unsupported())
}

/// The worker of the plugins linked into this binary.
pub fn serve_linked_plugins() -> Result<SpawnedPluginNativeWorker> {
    Err(err_plugin_native_unsupported())
}

/// Go `pluginNativeSocketPair`.
pub fn plugin_native_socket_pair() -> Result<(Arc<dyn PluginNativeConn>, PluginNativeFile)> {
    Err(err_plugin_native_unsupported())
}

/// Go `sendPluginNativeFrameWithFile`.
pub fn send_plugin_native_frame_with_file(conn: &PluginNativeSocket, _data: &[u8], _file: &PluginNativeFile) -> io::Result<()> {
    match *conn {}
}

/// Go `pluginNativeMemfdExecutable`.
pub fn plugin_native_memfd_executable(_data: &[u8]) -> Result<(String, PluginNativeMemfd)> {
    Err(err_plugin_native_unsupported())
}

/// Go `pluginNativePathExecutable`.
pub fn plugin_native_path_executable(_path: &str) -> bool {
    false
}
