//! What the tests of the worker processes and of the shared proxy share: a
//! fake daemon on the control connection and free ports.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use super::ipc::{encode_ipc_line, IpcDialer, IpcRead, IpcWrite};
use crate::model::IPCMessage;

/// Serializes the tests that pick free ports and bind them later (a test
/// running in parallel could take the port in between).
pub(crate) async fn port_guard() -> tokio::sync::MutexGuard<'static, ()> {
    static PORTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    PORTS.lock().await
}

/// A daemon end of the control connection: a TCP listener the worker
/// dials (any stream will do; production uses the unix socket).
pub(crate) struct TcpDialerForTests(pub(crate) SocketAddr);

impl IpcDialer for TcpDialerForTests {
    fn dial(&self) -> Pin<Box<dyn Future<Output = io::Result<(IpcRead, IpcWrite)>> + Send + '_>> {
        Box::pin(async move {
            let stream = TcpStream::connect(self.0).await?;
            let (r, w) = stream.into_split();
            Ok((Box::new(r) as IpcRead, Box::new(w) as IpcWrite))
        })
    }
}

/// The daemon side of one connection.
pub(crate) struct FakeDaemon {
    lines: tokio::io::Lines<BufReader<tokio::net::tcp::OwnedReadHalf>>,
    pub(crate) writer: tokio::net::tcp::OwnedWriteHalf,
}

impl FakeDaemon {
    pub(crate) async fn accept(listener: &TcpListener) -> FakeDaemon {
        let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept()).await.expect("worker dials").unwrap();
        let (r, w) = stream.into_split();
        FakeDaemon { lines: BufReader::new(r).lines(), writer: w }
    }

    pub(crate) async fn line(&mut self) -> String {
        tokio::time::timeout(Duration::from_secs(10), self.lines.next_line()).await.expect("line in time").unwrap().expect("line")
    }

    /// The next line of the given type.
    pub(crate) async fn expect_type(&mut self, ty: &str) -> String {
        loop {
            let line = self.line().await;
            if line.starts_with(&format!("{{\"type\":\"{ty}\"")) {
                return line;
            }
        }
    }

    pub(crate) async fn send(&mut self, msg: &IPCMessage) {
        self.writer.write_all(&encode_ipc_line(msg).unwrap()).await.unwrap();
    }
}

pub(crate) fn free_port() -> i64 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port() as i64
}
