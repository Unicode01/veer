//! The worker side of the control socket (Go `sendIPC`, `writeIPC`,
//! `registerIPCConnection` and the reconnect loops of `runWorker`,
//! `runRangeWorker` and `runSharedProxy`): newline-delimited `IPCMessage`
//! JSON in both directions, encoded with Go's encoding/json rules; lines
//! read like Go's `bufio.Scanner` with a 1 MiB buffer (a longer line ends
//! the connection); writes serialized per connection with a 5 s deadline
//! (a failed write closes the connection); dial and reconnect every 2 s.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::gocontext::Ctx;
use crate::gosync::Mutex;
use crate::model::IPCMessage;

/// Go's scanner buffer and maximum token size on both sides.
pub const IPC_MAX_LINE_BYTES: usize = 1024 * 1024;
/// Go `workerControlWriteTimeout`.
pub const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// The workers' dial and reconnect delay.
pub const IPC_RECONNECT_DELAY: Duration = Duration::from_secs(2);

pub type IpcRead = Box<dyn AsyncRead + Send + Unpin>;
pub type IpcWrite = Box<dyn AsyncWrite + Send + Unpin>;

/// Go `writeIPC`'s bytes: `json.Marshal(msg)` and a newline.
// RIIR-NEEDS(3d-1): procmgr.go `writeIPC`/`writeIPCWithTimeout` are the
// daemon's side of the same framing; build them on this encoder.
pub fn encode_ipc_line(msg: &IPCMessage) -> Result<Vec<u8>> {
    let mut data = veer_gocompat::json::marshal(msg).map_err(|err| anyhow!("encode control message: {err}"))?;
    data.push(b'\n');
    Ok(data)
}

/// One control connection's write half (Go's conn plus `writeMu`); closing
/// it ends the connection's reader too.
pub struct IpcConn {
    writer: tokio::sync::Mutex<IpcWrite>,
    closed: Ctx,
}

impl IpcConn {
    pub fn new(writer: IpcWrite) -> Arc<IpcConn> {
        Arc::new(IpcConn { writer: tokio::sync::Mutex::new(writer), closed: Ctx::background() })
    }

    /// Go `writeIPC(conn, msg)` (5 s deadline). The caller closes the
    /// connection on failure.
    pub async fn write(&self, msg: &IPCMessage) -> Result<()> {
        let data = encode_ipc_line(msg)?;
        let mut writer = self.writer.lock().await;
        match tokio::time::timeout(IPC_WRITE_TIMEOUT, writer.write_all(&data)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(anyhow!("write control message: {}", veer_gocompat::os::io_text(&err))),
            Err(_) => Err(anyhow!("write control message: i/o timeout")),
        }
    }

    pub fn close(&self) {
        self.closed.cancel();
    }

    pub fn is_closed(&self) -> bool {
        self.closed.is_done()
    }

    pub async fn closed(&self) {
        self.closed.done().await
    }
}

/// Go's `ipcConn` (behind `connMu`) and `sendIPC`.
#[derive(Default)]
pub struct IpcClient {
    current: Mutex<Option<Arc<IpcConn>>>,
}

impl IpcClient {
    /// `ipcConn != nil`.
    pub fn is_connected(&self) -> bool {
        self.current.lock().is_some()
    }

    /// Go `sendIPC`: writes on the current connection; a failure closes it.
    pub async fn send(&self, msg: &IPCMessage) -> Result<()> {
        let conn = self.current.lock().clone();
        let Some(conn) = conn else { return Err(anyhow!("use of closed network connection")) };
        if let Err(err) = conn.write(msg).await {
            conn.close();
            return Err(err);
        }
        Ok(())
    }

    fn set(&self, conn: Arc<IpcConn>) {
        *self.current.lock() = Some(conn);
    }

    /// Clears the current connection if it is `conn`.
    fn clear(&self, conn: &Arc<IpcConn>) {
        let mut current = self.current.lock();
        if current.as_ref().is_some_and(|c| Arc::ptr_eq(c, conn)) {
            *current = None;
        }
    }

    /// The shutdown path: drop and close the connection (Go's signal
    /// goroutine).
    pub fn close_current(&self) {
        if let Some(conn) = self.current.lock().take() {
            conn.close();
        }
    }
}

/// Go `bufio.Scanner` with `ScanLines` and a 1 MiB buffer and token limit:
/// lines without their `\n` (and a trailing `\r`), the last one also
/// without a newline at EOF; a line that does not fit is an error.
pub struct LineReader<R> {
    inner: R,
    buf: Vec<u8>,
    start: usize,
    eof: bool,
}

impl<R: AsyncRead + Unpin> LineReader<R> {
    pub fn new(inner: R) -> LineReader<R> {
        LineReader { inner, buf: Vec::with_capacity(4096), start: 0, eof: false }
    }

    fn take(&mut self, end: usize, next: usize) -> Vec<u8> {
        let mut line = self.buf[self.start..end].to_vec();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        self.start = next;
        line
    }

    /// The next line, `None` at EOF.
    pub async fn next_line(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            if let Some(pos) = self.buf[self.start..].iter().position(|&b| b == b'\n') {
                let end = self.start + pos;
                return Ok(Some(self.take(end, end + 1)));
            }
            if self.eof {
                if self.start < self.buf.len() {
                    let end = self.buf.len();
                    return Ok(Some(self.take(end, end)));
                }
                return Ok(None);
            }
            if self.start > 0 {
                self.buf.drain(..self.start);
                self.start = 0;
            }
            if self.buf.len() >= IPC_MAX_LINE_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bufio.Scanner: token too long"));
            }
            let room = (IPC_MAX_LINE_BYTES - self.buf.len()).min(64 * 1024);
            let old = self.buf.len();
            self.buf.resize(old + room, 0);
            let n = self.inner.read(&mut self.buf[old..]).await;
            match n {
                Ok(n) => {
                    self.buf.truncate(old + n);
                    if n == 0 {
                        self.eof = true;
                    }
                }
                Err(err) => {
                    self.buf.truncate(old);
                    return Err(err);
                }
            }
        }
    }
}

/// How a worker reaches the daemon: the unix control socket in production,
/// any stream in tests.
pub trait IpcDialer: Send + Sync {
    fn dial(&self) -> Pin<Box<dyn Future<Output = io::Result<(IpcRead, IpcWrite)>> + Send + '_>>;
}

/// Dials the daemon's unix control socket (Go `net.Dialer.DialContext(ctx,
/// "unix", sockPath)`).
pub struct UnixSocketDialer(pub String);

impl IpcDialer for UnixSocketDialer {
    fn dial(&self) -> Pin<Box<dyn Future<Output = io::Result<(IpcRead, IpcWrite)>> + Send + '_>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                let stream = tokio::net::UnixStream::connect(&self.0).await?;
                let (r, w) = stream.into_split();
                Ok((Box::new(r) as IpcRead, Box::new(w) as IpcWrite))
            }
            #[cfg(not(unix))]
            {
                Err(io::Error::new(io::ErrorKind::Unsupported, format!("dial unix {}: unix sockets are not supported here", self.0)))
            }
        })
    }
}

/// What a message handler tells the connection loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcFlow {
    Continue,
    /// `stop`: the worker returns.
    Exit,
}

/// Why [`run_ipc_loop`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcLoopExit {
    /// The worker's context was cancelled (SIGINT/SIGTERM).
    Canceled,
    /// A handler returned [`IpcFlow::Exit`].
    Stopped,
}

/// The messages a worker reacts to.
pub trait IpcHandler: Send + Sync {
    fn handle(&self, msg: IPCMessage) -> impl Future<Output = IpcFlow> + Send;
}

async fn sleep_or_done(ctx: &Ctx, delay: Duration) -> bool {
    tokio::select! {
        _ = ctx.done() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

/// The reconnect loop of Go's `runWorker`/`runRangeWorker`/`runSharedProxy`:
/// dial (retrying every 2 s), send `register` (a failed register write
/// dials again at once), then handle lines until EOF, a read error, a
/// failed write or cancellation; log `disconnected` and dial again after
/// 2 s. Listeners keep running meanwhile.
pub async fn run_ipc_loop<H: IpcHandler>(ctx: &Ctx, dialer: &dyn IpcDialer, client: &IpcClient, register: &IPCMessage, disconnected_log: &str, handler: &H) -> IpcLoopExit {
    loop {
        if ctx.is_done() {
            return IpcLoopExit::Canceled;
        }
        let dialed = tokio::select! {
            _ = ctx.done() => return IpcLoopExit::Canceled,
            dialed = dialer.dial() => dialed,
        };
        let (reader, writer) = match dialed {
            Ok(halves) => halves,
            Err(_) => {
                if !sleep_or_done(ctx, IPC_RECONNECT_DELAY).await {
                    return IpcLoopExit::Canceled;
                }
                continue;
            }
        };
        let conn = IpcConn::new(writer);
        // Go registerIPCConnection: write first, then publish the conn.
        if conn.write(register).await.is_err() {
            conn.close();
            continue;
        }
        client.set(conn.clone());
        let mut lines = LineReader::new(reader);
        let mut exit = None;
        loop {
            let line = tokio::select! {
                biased;
                _ = ctx.done() => break,
                _ = conn.closed() => break,
                line = lines.next_line() => line,
            };
            let line = match line {
                Ok(Some(line)) => line,
                Ok(None) | Err(_) => break,
            };
            let mut msg = IPCMessage::default();
            if veer_gocompat::json::unmarshal(&line, &mut msg).is_err() {
                continue;
            }
            if handler.handle(msg).await == IpcFlow::Exit {
                exit = Some(IpcLoopExit::Stopped);
                break;
            }
        }
        client.clear(&conn);
        conn.close();
        if let Some(exit) = exit {
            return exit;
        }
        if ctx.is_done() {
            return IpcLoopExit::Canceled;
        }
        veer_gocompat::log::printf!("{disconnected_log}");
        if !sleep_or_done(ctx, IPC_RECONNECT_DELAY).await {
            return IpcLoopExit::Canceled;
        }
    }
}

/// A context cancelled by SIGINT or SIGTERM (Go `signal.NotifyContext`:
/// the handlers are installed before this returns). Call inside the
/// runtime.
pub fn signal_context() -> Ctx {
    let ctx = Ctx::background();
    let cancel = ctx.clone();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) {
            tokio::spawn(async move {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
                cancel.cancel();
            });
        }
    }
    #[cfg(not(unix))]
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            cancel.cancel();
        }
    });
    ctx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn lines_read_like_go_scanner() {
        let data = b"one\r\ntwo\n\nlast".to_vec();
        let mut reader = LineReader::new(&data[..]);
        let mut lines = Vec::new();
        while let Some(line) = reader.next_line().await.unwrap() {
            lines.push(String::from_utf8(line).unwrap());
        }
        assert_eq!(lines, ["one", "two", "", "last"]);

        // A line of exactly 1 MiB - 1 bytes plus its newline fits; one more
        // byte does not.
        let mut fits = vec![b'a'; IPC_MAX_LINE_BYTES - 1];
        fits.push(b'\n');
        let mut reader = LineReader::new(&fits[..]);
        assert_eq!(reader.next_line().await.unwrap().unwrap().len(), IPC_MAX_LINE_BYTES - 1);
        let mut too_long = vec![b'a'; IPC_MAX_LINE_BYTES];
        too_long.push(b'\n');
        let mut reader = LineReader::new(&too_long[..]);
        assert!(reader.next_line().await.is_err());
    }

    #[test]
    fn register_lines_are_go_json() {
        let msg = IPCMessage { r#type: "register".into(), worker_index: 2, binary_hash: "ab<>".into(), ..Default::default() };
        assert_eq!(String::from_utf8(encode_ipc_line(&msg).unwrap()).unwrap(), "{\"type\":\"register\",\"worker_index\":2,\"binary_hash\":\"ab\\u003c\\u003e\"}\n");
        let msg = IPCMessage { r#type: "register_proxy".into(), ..Default::default() };
        assert_eq!(String::from_utf8(encode_ipc_line(&msg).unwrap()).unwrap(), "{\"type\":\"register_proxy\"}\n");
    }
}
