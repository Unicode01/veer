//! Go `proxyTCPBidirectional`, `countingConn` and `copyCountingBuffer`:
//! the two copy directions of a relayed TCP session, each counting the
//! bytes it wrote, with half-close propagation (a direction that ends shuts
//! down the write side of the socket it wrote to). Both sockets close only
//! when both directions are done.
//!
//! On Linux a TCP-to-TCP direction moves its bytes with splice(2) through a
//! pipe, as Go's `TCPConn.ReadFrom` does (pipe of 1 MiB, non-blocking);
//! elsewhere, or when splice is refused, it copies through a 128 KiB buffer
//! (Go `tcpProxyBufferSize`).

use std::io;
use std::net::Shutdown;
use std::sync::atomic::{AtomicI64, Ordering};

use socket2::SockRef;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

use crate::listener_set::TCP_PROXY_BUFFER_SIZE;

fn add(counter: Option<&AtomicI64>, n: usize) {
    if let Some(counter) = counter {
        if n > 0 {
            counter.fetch_add(n as i64, Ordering::Relaxed);
        }
    }
}

/// Go `closeWriteIfPossible`.
fn close_write(conn: &TcpStream) {
    let _ = SockRef::from(conn).shutdown(Shutdown::Write);
}

/// Writes all of `data` to `dst`, counting what was written.
async fn write_all_counting(dst: &TcpStream, mut data: &[u8], counter: Option<&AtomicI64>) -> io::Result<()> {
    while !data.is_empty() {
        dst.writable().await?;
        match dst.try_write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                add(counter, n);
                data = &data[n..];
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Go `copyCountingBuffer` between two TCP sockets.
async fn buffered_copy(src: &TcpStream, dst: &TcpStream, counter: Option<&AtomicI64>) -> io::Result<()> {
    let mut buf = vec![0u8; TCP_PROXY_BUFFER_SIZE];
    loop {
        src.readable().await?;
        let n = match src.try_read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        };
        write_all_counting(dst, &buf[..n], counter).await?;
    }
}

#[cfg(target_os = "linux")]
mod splice {
    use std::io;
    use std::os::fd::{AsFd, OwnedFd};
    use std::sync::atomic::AtomicI64;

    use rustix::pipe::{fcntl_setpipe_size, pipe_with, splice, PipeFlags, SpliceFlags};
    use tokio::io::Interest;
    use tokio::net::TcpStream;

    use super::add;

    /// Go `maxSpliceSize`.
    const MAX_SPLICE_SIZE: usize = 1 << 20;

    /// The outcome of [`copy`]: `Unsupported` when the first splice was
    /// refused before anything moved (Go's `handled == false`).
    pub enum Outcome {
        Done(io::Result<()>),
        Unsupported,
    }

    fn new_pipe() -> Option<(OwnedFd, OwnedFd)> {
        let (r, w) = pipe_with(PipeFlags::CLOEXEC | PipeFlags::NONBLOCK).ok()?;
        let _ = fcntl_setpipe_size(&r, MAX_SPLICE_SIZE);
        Some((r, w))
    }

    pub async fn copy(src: &TcpStream, dst: &TcpStream, counter: Option<&AtomicI64>) -> Outcome {
        let Some((pr, pw)) = new_pipe() else { return Outcome::Unsupported };
        let flags = SpliceFlags::MOVE | SpliceFlags::NONBLOCK;
        let mut moved_any = false;
        loop {
            // Socket to pipe (the pipe is empty here, so EAGAIN means the
            // socket has nothing to read).
            let n = loop {
                if let Err(err) = src.readable().await {
                    return Outcome::Done(Err(err));
                }
                match src.try_io(Interest::READABLE, || splice(src.as_fd(), None, &pw, None, MAX_SPLICE_SIZE, flags).map_err(io::Error::from)) {
                    Ok(n) => break n,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    // EINVAL / ENOSYS: this pair cannot splice.
                    Err(err) if !moved_any && matches!(err.raw_os_error(), Some(22) | Some(38)) => return Outcome::Unsupported,
                    Err(err) => return Outcome::Done(Err(err)),
                }
            };
            if n == 0 {
                return Outcome::Done(Ok(()));
            }
            moved_any = true;
            // Pipe to socket (EAGAIN means the socket's send buffer is full).
            let mut pending = n;
            while pending > 0 {
                if let Err(err) = dst.writable().await {
                    return Outcome::Done(Err(err));
                }
                match dst.try_io(Interest::WRITABLE, || splice(&pr, None, dst.as_fd(), None, pending, flags).map_err(io::Error::from)) {
                    Ok(0) => return Outcome::Done(Err(io::ErrorKind::WriteZero.into())),
                    Ok(written) => {
                        add(counter, written);
                        pending -= written;
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Outcome::Done(Err(err)),
                }
            }
        }
    }
}

/// One direction between two TCP sockets: splice on Linux, else buffered.
async fn copy_tcp(src: &TcpStream, dst: &TcpStream, counter: Option<&AtomicI64>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let splice::Outcome::Done(result) = splice::copy(src, dst, counter).await {
        return result;
    }
    buffered_copy(src, dst, counter).await
}

/// Go `proxyTCPBidirectional(dst, src, srcReader, inCounter, outCounter)`:
/// `prefix` holds what was already read from `src` (the shared proxy's
/// peeked ClientHello) and goes to `dst` first. `in_counter` counts bytes
/// written to `dst`, `out_counter` bytes written to `src`. Returns when
/// both directions ended; the caller drops (closes) both sockets.
pub async fn proxy_tcp_bidirectional(dst: &TcpStream, src: &TcpStream, prefix: &[u8], in_counter: Option<&AtomicI64>, out_counter: Option<&AtomicI64>) {
    let inbound = async {
        if write_all_counting(dst, prefix, in_counter).await.is_ok() {
            let _ = copy_tcp(src, dst, in_counter).await;
        }
        close_write(dst);
    };
    let outbound = async {
        let _ = copy_tcp(dst, src, out_counter).await;
        close_write(src);
    };
    tokio::join!(inbound, outbound);
}

/// The generic form of [`proxy_tcp_bidirectional`] for streams that are not
/// plain TCP sockets (the shared proxy's upgraded HTTP connections): Go
/// `io.Copy` through a 128 KiB buffer per direction, half-close by
/// `shutdown`. Counting, if any, is in the streams themselves. Returns when
/// both directions ended or one failed (Go's `switchProtocolCopier`).
pub async fn proxy_streams<A, B>(a: &mut A, b: &mut B)
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let _ = tokio::io::copy_bidirectional_with_sizes(a, b, TCP_PROXY_BUFFER_SIZE, TCP_PROXY_BUFFER_SIZE).await;
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    #[tokio::test]
    async fn relays_both_ways_with_half_close_and_counts() {
        // client <-> (src | proxy | dst) <-> backend
        let (mut client, src) = pair().await;
        let (dst, mut backend) = pair().await;
        let in_count = Arc::new(AtomicI64::new(0));
        let out_count = Arc::new(AtomicI64::new(0));
        let (ic, oc) = (in_count.clone(), out_count.clone());
        let relay = tokio::spawn(async move {
            proxy_tcp_bidirectional(&dst, &src, b"hello ", Some(&ic), Some(&oc)).await;
        });
        let payload = vec![7u8; 3 * 1024 * 1024];
        let writer = {
            let payload = payload.clone();
            async move {
                client.write_all(&payload).await.unwrap();
                client.shutdown().await.unwrap();
                let mut back = Vec::new();
                client.read_to_end(&mut back).await.unwrap();
                back
            }
        };
        let reader = async move {
            let mut got = Vec::new();
            backend.read_to_end(&mut got).await.unwrap();
            backend.write_all(b"bye").await.unwrap();
            backend.shutdown().await.unwrap();
            got
        };
        let (back, got) = tokio::join!(writer, reader);
        relay.await.unwrap();
        assert_eq!(&got[..6], b"hello ");
        assert_eq!(got.len(), 6 + payload.len());
        assert_eq!(back, b"bye");
        assert_eq!(in_count.load(Ordering::Relaxed), got.len() as i64);
        assert_eq!(out_count.load(Ordering::Relaxed), 3);
    }
}
