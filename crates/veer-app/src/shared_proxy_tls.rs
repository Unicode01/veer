//! Port of internal/app/shared_proxy_tls.go: assembles only the TLS
//! ClientHello for routing and leaves the original records buffered, so
//! the backend receives the exact TLS wire stream, fragmentation included.
//! [`PeekReader`] is the `bufio.Reader` (64 KiB) it peeks through.

use std::io;

use anyhow::{anyhow, Error, Result};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::shared_proxy::{SHARED_PROXY_MAX_TLS_RECORD_BYTES, SHARED_PROXY_TLS_READ_BUFFER_SIZE};

/// Go `bufio.Reader` as the proxy peeks with it: bytes read so far stay
/// buffered (they are forwarded first), at most `cap` of them.
pub struct PeekReader<R> {
    inner: R,
    buf: Vec<u8>,
    cap: usize,
}

impl<R: AsyncRead + Unpin> PeekReader<R> {
    pub fn new(inner: R, cap: usize) -> PeekReader<R> {
        PeekReader { inner, buf: Vec::new(), cap }
    }

    /// Go `Peek(n)`: the first `n` bytes; `EOF` when the stream ends
    /// first, `bufio: buffer full` past the buffer size.
    pub async fn peek(&mut self, n: usize) -> io::Result<&[u8]> {
        if n > self.cap {
            return Err(io::Error::other("bufio: buffer full"));
        }
        while self.buf.len() < n {
            let old = self.buf.len();
            self.buf.resize(self.cap, 0);
            let read = self.inner.read(&mut self.buf[old..]).await;
            match read {
                Ok(0) => {
                    self.buf.truncate(old);
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
                }
                Ok(m) => self.buf.truncate(old + m),
                Err(err) => {
                    self.buf.truncate(old);
                    return Err(err);
                }
            }
        }
        Ok(&self.buf[..n])
    }

    /// The buffered bytes.
    pub fn buffered(&self) -> &[u8] {
        &self.buf
    }

    /// The stream and the bytes buffered from it, without the rest of the
    /// buffer: a connection keeps them until it ends.
    pub fn into_parts(mut self) -> (R, Vec<u8>) {
        self.buf.shrink_to_fit();
        (self.inner, self.buf)
    }
}

fn io_err(err: io::Error) -> Error {
    if err.kind() == io::ErrorKind::UnexpectedEof {
        return anyhow!("EOF");
    }
    anyhow!("{}", veer_gocompat::os::io_text(&err))
}

/// Go `peekSharedProxyClientHello(br)`: the ClientHello as one handshake
/// record (header `16 03 03` and its length), read from the possibly
/// fragmented records without consuming them.
pub async fn peek_shared_proxy_client_hello<R: AsyncRead + Unpin>(br: &mut PeekReader<R>) -> Result<Vec<u8>> {
    let mut hello = vec![0x16, 3, 3, 0, 0];
    let mut offset = 0usize;
    while offset + 5 <= SHARED_PROXY_TLS_READ_BUFFER_SIZE {
        let header = br.peek(offset + 5).await.map_err(io_err)?[offset..].to_vec();
        if header[0] != 0x16 || header[1] != 3 {
            return Err(anyhow!("invalid TLS handshake record"));
        }
        let size = (header[3] as usize) << 8 | header[4] as usize;
        if size == 0 || size > SHARED_PROXY_MAX_TLS_RECORD_BYTES || offset + 5 + size > SHARED_PROXY_TLS_READ_BUFFER_SIZE {
            return Err(anyhow!("TLS ClientHello exceeds routing limit"));
        }
        let records = br.peek(offset + 5 + size).await.map_err(io_err)?;
        hello.extend_from_slice(&records[offset + 5..]);
        offset += 5 + size;
        if hello.len() < 9 {
            continue;
        }
        if hello[5] != 1 {
            return Err(anyhow!("expected TLS ClientHello"));
        }
        let length = (hello[6] as usize) << 16 | (hello[7] as usize) << 8 | hello[8] as usize;
        if length + 9 > SHARED_PROXY_TLS_READ_BUFFER_SIZE {
            return Err(anyhow!("TLS ClientHello exceeds routing limit"));
        }
        if hello.len() >= length + 9 {
            hello.truncate(length + 9);
            hello[3] = ((length + 4) >> 8) as u8;
            hello[4] = (length + 4) as u8;
            return Ok(hello);
        }
    }
    Err(anyhow!("TLS ClientHello exceeds routing limit"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared_proxy::extract_sni;
    use crate::shared_proxy_quic_initial::tests_support::build_shared_quic_test_client_hello;

    // shared_proxy_tls_test.go TestSharedTLSClientHelloFragmentation.
    #[tokio::test]
    async fn client_hello_fragmentation() {
        let hello = build_shared_quic_test_client_hello("fragmented.example.test");
        for split in 1..hello.len() {
            let mut wire = Vec::new();
            for data in [&hello[..split], &hello[split..]] {
                wire.extend_from_slice(&[0x16, 3, 3, (data.len() >> 8) as u8, data.len() as u8]);
                wire.extend_from_slice(data);
            }
            let mut br = PeekReader::new(&wire[..], SHARED_PROXY_TLS_READ_BUFFER_SIZE);
            let record = peek_shared_proxy_client_hello(&mut br).await.unwrap_or_else(|err| panic!("split {split}: {err:#}"));
            assert_eq!(extract_sni(&record), b"fragmented.example.test", "split {split}");
            let (rest, buffered) = br.into_parts();
            assert!(buffered.capacity() < 2 * wire.len(), "a connection keeps {} bytes for a ClientHello of {}", buffered.capacity(), wire.len());
            let mut all = buffered;
            all.extend_from_slice(rest);
            assert_eq!(all, wire, "split {split}: TLS bytes consumed or changed");
        }
    }

    // TestSharedTLSClientHelloRejectsIncompleteOrOversized.
    #[tokio::test]
    async fn client_hello_rejects_incomplete_or_oversized() {
        let wires: [&[u8]; 4] = [&[0x16, 3, 3, 0, 4, 1, 0xff, 0xff, 0xff], &[0x16, 3, 3, 0, 4, 1, 0, 0, 1], &[0x16, 3, 3, 0, 0], &[0x17, 3, 3, 0, 1, 0]];
        for wire in wires {
            let mut br = PeekReader::new(wire, SHARED_PROXY_TLS_READ_BUFFER_SIZE);
            assert!(peek_shared_proxy_client_hello(&mut br).await.is_err(), "accepted invalid hello {wire:x?}");
        }
    }
}
