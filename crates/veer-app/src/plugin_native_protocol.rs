//! Port of internal/app/plugin_native_protocol.go: the frames between the
//! host and veer-plugin-worker. The layout must match
//! sdk/native/worker/src/frame.rs: a little-endian u32 length, then
//!
//! ```text
//! u8 type, u8 flags, u16 reserved, u32 instance, u64 id, u64 ref,
//! i32 status, u32 name_len, name bytes, payload bytes.
//! ```
//!
//! Go read frames from a `net.Conn` with read deadlines; here a frame
//! reader reads from a [`PluginNativeConn`], whose reads take the deadline
//! (an absolute instant, as Go's) and fail with
//! [`std::io::ErrorKind::TimedOut`] when it passes.

use std::io;
use std::sync::Arc;
use std::time::Instant;

use crate::plugin_host_protocol::{PLUGIN_HOST_MAX_CHILD_FRAME_BYTES, PLUGIN_HOST_MAX_PARENT_FRAME_BYTES};

pub const PLUGIN_NATIVE_FRAME_HEADER_LEN: usize = 32;

pub const PLUGIN_NATIVE_FRAME_HELLO: u8 = 1;
pub const PLUGIN_NATIVE_FRAME_LOAD: u8 = 2;
pub const PLUGIN_NATIVE_FRAME_LOADED: u8 = 3;
pub const PLUGIN_NATIVE_FRAME_MSG: u8 = 4;
pub const PLUGIN_NATIVE_FRAME_RESULT: u8 = 5;
pub const PLUGIN_NATIVE_FRAME_CALL: u8 = 6;
pub const PLUGIN_NATIVE_FRAME_CALL_REPLY: u8 = 7;
pub const PLUGIN_NATIVE_FRAME_UNLOAD: u8 = 8;
pub const PLUGIN_NATIVE_FRAME_UNLOADED: u8 = 9;
pub const PLUGIN_NATIVE_FRAME_POST: u8 = 10;
pub const PLUGIN_NATIVE_FRAME_LOG: u8 = 11;
pub const PLUGIN_NATIVE_FRAME_SHUTDOWN: u8 = 12;

/// Frames to the worker (Go `pluginNativeMaxHostFrameBytes`).
pub const PLUGIN_NATIVE_MAX_HOST_FRAME_BYTES: usize = PLUGIN_HOST_MAX_PARENT_FRAME_BYTES as usize;
/// Frames from the worker (Go `pluginNativeMaxWorkerFrameBytes`).
pub const PLUGIN_NATIVE_MAX_WORKER_FRAME_BYTES: usize = PLUGIN_HOST_MAX_CHILD_FRAME_BYTES as usize;

// Status codes from veer_plugin.h.
pub const PLUGIN_NATIVE_STATUS_OK: i32 = 0;
pub const PLUGIN_NATIVE_STATUS_UNHANDLED: i32 = 1;
pub const PLUGIN_NATIVE_STATUS_ERROR: i32 = -1;
pub const PLUGIN_NATIVE_STATUS_INVALID: i32 = -2;
pub const PLUGIN_NATIVE_STATUS_PERM: i32 = -3;
pub const PLUGIN_NATIVE_STATUS_SHUTDOWN: i32 = -4;
pub const PLUGIN_NATIVE_STATUS_NO_MEMORY: i32 = -5;

// Message kinds from veer_msg_kind.
pub const PLUGIN_NATIVE_MSG_RECONCILE: u32 = 1;
pub const PLUGIN_NATIVE_MSG_DEACTIVATE: u32 = 2;
pub const PLUGIN_NATIVE_MSG_EVENT: u32 = 3;
pub const PLUGIN_NATIVE_MSG_TIMER: u32 = 4;
pub const PLUGIN_NATIVE_MSG_ACTION: u32 = 5;
pub const PLUGIN_NATIVE_MSG_RESOURCE_APPLY: u32 = 6;
pub const PLUGIN_NATIVE_MSG_RESOURCE_MIGRATE: u32 = 7;
pub const PLUGIN_NATIVE_MSG_EBPF_MIGRATE: u32 = 8;
pub const PLUGIN_NATIVE_MSG_UPGRADE_SNAPSHOT: u32 = 9;
pub const PLUGIN_NATIVE_MSG_UPGRADE_RESTORE: u32 = 10;
pub const PLUGIN_NATIVE_MSG_WAKE: u32 = 11;

/// Go `pluginNativeFrame`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PluginNativeFrame {
    pub frame_type: u8,
    pub flags: u8,
    pub instance: u32,
    pub id: u64,
    pub reference: u64,
    pub status: i32,
    pub name: Vec<u8>,
    pub payload: Vec<u8>,
}

/// Go `pluginNativeMessageKind`.
pub fn plugin_native_message_kind(event_kind: &str) -> u32 {
    match event_kind {
        "reconcile" => PLUGIN_NATIVE_MSG_RECONCILE,
        "deactivate" => PLUGIN_NATIVE_MSG_DEACTIVATE,
        // Bus events, socket notifications and ring buffer batches.
        "event" | "socket" | "worker" => PLUGIN_NATIVE_MSG_EVENT,
        "timer" => PLUGIN_NATIVE_MSG_TIMER,
        "action" => PLUGIN_NATIVE_MSG_ACTION,
        "resource_apply" => PLUGIN_NATIVE_MSG_RESOURCE_APPLY,
        "resource_migrate" => PLUGIN_NATIVE_MSG_RESOURCE_MIGRATE,
        "ebpf_state_migrate" => PLUGIN_NATIVE_MSG_EBPF_MIGRATE,
        "upgrade_snapshot" => PLUGIN_NATIVE_MSG_UPGRADE_SNAPSHOT,
        "upgrade_restore" => PLUGIN_NATIVE_MSG_UPGRADE_RESTORE,
        "wake" => PLUGIN_NATIVE_MSG_WAKE,
        _ => PLUGIN_NATIVE_MSG_RECONCILE,
    }
}

/// Go `encodePluginNativeFrame`: a frame in one buffer, so it is written
/// with a single system call.
pub fn encode_plugin_native_frame(frame: &PluginNativeFrame) -> Vec<u8> {
    let length = PLUGIN_NATIVE_FRAME_HEADER_LEN + frame.name.len() + frame.payload.len();
    let mut out = Vec::with_capacity(4 + length);
    out.extend_from_slice(&(length as u32).to_le_bytes());
    out.push(frame.frame_type);
    out.push(frame.flags);
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&frame.instance.to_le_bytes());
    out.extend_from_slice(&frame.id.to_le_bytes());
    out.extend_from_slice(&frame.reference.to_le_bytes());
    out.extend_from_slice(&(frame.status as u32).to_le_bytes());
    out.extend_from_slice(&(frame.name.len() as u32).to_le_bytes());
    out.extend_from_slice(&frame.name);
    out.extend_from_slice(&frame.payload);
    out
}

/// A connected stream socket of the worker protocol (Go's `net.Conn` as
/// the host uses it). Reads honour an absolute deadline; `close` wakes a
/// reader blocked on another thread.
pub trait PluginNativeConn: Send + Sync {
    /// Reads into `buf`; `Ok(0)` is end of stream. Past the deadline the
    /// read fails with `ErrorKind::TimedOut` (Go `os.ErrDeadlineExceeded`).
    fn read(&self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize>;
    /// Writes all of `data` (Go's `Write` of one frame).
    fn write_all(&self, data: &[u8]) -> io::Result<()>;
    /// Not in Go: writes all of `data` with `fd` passed along (SCM_RIGHTS
    /// on its first byte). Only a unix socket can.
    #[cfg(unix)]
    fn write_all_with_fd(&self, _data: &[u8], _fd: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "this connection cannot pass descriptors"))
    }
    /// Closes the connection (Go `Close`).
    fn close(&self);
}

/// Whether `err` is a read past its deadline (Go `errors.Is(err, os.ErrDeadlineExceeded)`).
pub fn plugin_native_deadline_exceeded(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
}

/// Whether `err` is the end of the stream (Go `io.EOF` or `net.ErrClosed`).
pub fn plugin_native_end_of_stream(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::UnexpectedEof && err.to_string() == "EOF"
}

/// Go's text for an I/O error of a frame read: `EOF`, `unexpected EOF`,
/// the frame format errors, or the OS error.
pub fn plugin_native_io_text(err: &io::Error) -> String {
    match err.kind() {
        io::ErrorKind::UnexpectedEof | io::ErrorKind::InvalidData => err.to_string(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "i/o timeout".to_string(),
        _ => veer_gocompat::os::io_text(err),
    }
}

fn eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")
}

fn unexpected_eof() -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF")
}

/// Go `pluginNativeFrameReader`: frames from a connection through a
/// 64 KiB buffer.
pub struct PluginNativeFrameReader {
    conn: Arc<dyn PluginNativeConn>,
    max: usize,
    buffer: Vec<u8>,
    start: usize,
    end: usize,
    /// Go's read deadline of the connection (`SetReadDeadline`).
    pub deadline: Option<Instant>,
}

impl PluginNativeFrameReader {
    /// Go `newPluginNativeFrameReader`.
    pub fn new(conn: Arc<dyn PluginNativeConn>, max_bytes: usize) -> PluginNativeFrameReader {
        PluginNativeFrameReader { conn, max: max_bytes, buffer: vec![0u8; 64 << 10], start: 0, end: 0, deadline: None }
    }

    /// Go `io.ReadFull` through the buffer: `EOF` when nothing was read,
    /// `unexpected EOF` when part of it was.
    fn read_full(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut filled = 0;
        while filled < out.len() {
            if self.start == self.end {
                let want = out.len() - filled;
                if want >= self.buffer.len() {
                    // Large reads go straight into the destination, as bufio's do.
                    let read = self.conn.read(&mut out[filled..], self.deadline)?;
                    if read == 0 {
                        return Err(if filled == 0 { eof() } else { unexpected_eof() });
                    }
                    filled += read;
                    continue;
                }
                let read = self.conn.read(&mut self.buffer, self.deadline)?;
                if read == 0 {
                    return Err(if filled == 0 { eof() } else { unexpected_eof() });
                }
                self.start = 0;
                self.end = read;
            }
            let take = (self.end - self.start).min(out.len() - filled);
            out[filled..filled + take].copy_from_slice(&self.buffer[self.start..self.start + take]);
            self.start += take;
            filled += take;
        }
        Ok(())
    }

    /// Go `Read`: one frame.
    pub fn read(&mut self) -> io::Result<PluginNativeFrame> {
        let mut header = [0u8; 4 + PLUGIN_NATIVE_FRAME_HEADER_LEN];
        self.read_full(&mut header)?;
        decode_plugin_native_frame_header(&header, self.max).and_then(|(mut frame, length, name_len)| {
            let mut rest = vec![0u8; length - PLUGIN_NATIVE_FRAME_HEADER_LEN];
            self.read_full(&mut rest)?;
            frame.payload = rest.split_off(name_len);
            frame.name = rest;
            Ok(frame)
        })
    }
}

/// The header checks of Go `Read`: the frame without its name and payload,
/// the frame length and the name length.
fn decode_plugin_native_frame_header(header: &[u8; 4 + PLUGIN_NATIVE_FRAME_HEADER_LEN], max: usize) -> io::Result<(PluginNativeFrame, usize, usize)> {
    let length = u32::from_le_bytes(header[0..4].try_into().expect("4 bytes")) as usize;
    if length < PLUGIN_NATIVE_FRAME_HEADER_LEN || length > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("plugin worker frame length {length} is out of range")));
    }
    let body = &header[4..];
    let name_len = u32::from_le_bytes(body[28..32].try_into().expect("4 bytes")) as usize;
    if name_len > length - PLUGIN_NATIVE_FRAME_HEADER_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "plugin worker frame name exceeds frame"));
    }
    let frame = PluginNativeFrame {
        frame_type: body[0],
        flags: body[1],
        instance: u32::from_le_bytes(body[4..8].try_into().expect("4 bytes")),
        id: u64::from_le_bytes(body[8..16].try_into().expect("8 bytes")),
        reference: u64::from_le_bytes(body[16..24].try_into().expect("8 bytes")),
        status: u32::from_le_bytes(body[24..28].try_into().expect("4 bytes")) as i32,
        name: Vec::new(),
        payload: Vec::new(),
    };
    Ok((frame, length, name_len))
}

/// An in-memory connection (Go's `net.Pipe` in the tests): bytes written to
/// one end are read from the other.
pub mod pipe {
    use std::collections::VecDeque;
    use std::io;
    use std::sync::Arc;
    use std::time::Instant;

    use super::PluginNativeConn;
    use crate::gosync::{Condvar, Mutex};

    #[derive(Default)]
    struct Direction {
        data: Mutex<(VecDeque<u8>, bool)>,
        cond: Condvar,
    }

    /// One end of an in-memory pipe.
    pub struct PipeConn {
        incoming: Arc<Direction>,
        outgoing: Arc<Direction>,
    }

    /// Go `net.Pipe`: two connected ends.
    pub fn plugin_native_pipe() -> (Arc<PipeConn>, Arc<PipeConn>) {
        let (a, b) = (Arc::new(Direction::default()), Arc::new(Direction::default()));
        (Arc::new(PipeConn { incoming: a.clone(), outgoing: b.clone() }), Arc::new(PipeConn { incoming: b, outgoing: a }))
    }

    impl PluginNativeConn for PipeConn {
        fn read(&self, buf: &mut [u8], deadline: Option<Instant>) -> io::Result<usize> {
            let mut state = self.incoming.data.lock();
            loop {
                if !state.0.is_empty() {
                    let take = buf.len().min(state.0.len());
                    for (slot, byte) in buf.iter_mut().zip(state.0.drain(..take)) {
                        *slot = byte;
                    }
                    return Ok(take);
                }
                if state.1 {
                    return Ok(0);
                }
                match deadline {
                    Some(deadline) => {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
                        }
                        state = self.incoming.cond.wait_timeout(state, deadline - now).0;
                    }
                    None => state = self.incoming.cond.wait(state),
                }
            }
        }

        fn write_all(&self, data: &[u8]) -> io::Result<()> {
            let mut state = self.outgoing.data.lock();
            if state.1 {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "io: read/write on closed pipe"));
            }
            state.0.extend(data.iter().copied());
            self.outgoing.cond.notify_all();
            Ok(())
        }

        fn close(&self) {
            for direction in [&self.incoming, &self.outgoing] {
                direction.data.lock().1 = true;
                direction.cond.notify_all();
            }
        }
    }
}

#[cfg(test)]
mod tests;
