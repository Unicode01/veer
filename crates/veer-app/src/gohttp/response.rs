//! Go `http.ResponseWriter` (the server's `*response`/`chunkWriter`) with
//! the response fully buffered: what Go would put on the wire is decided
//! when the handler returns ([`ResponseWriter::finish`]), with Go's rules
//! for the status, header snapshot, Content-Type sniffing, Content-Length
//! (set when the whole body fits Go's 2048-byte buffer), chunking above
//! that, HEAD and bodiless statuses, and closing after a body limit hit.
//!
//! As a recorder it is Go's `httptest.ResponseRecorder`: [`code`],
//! [`body`] and [`result_header`] give what a handler wrote.

use std::io;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::header::Header;
use super::request::{ConnShared, Request};
use super::sniff::detect_content_type;

/// Go `bufferBeforeChunkingSize`.
pub const BUFFER_BEFORE_CHUNKING_SIZE: usize = 2048;

/// Go `bodyAllowedForStatus`.
pub fn body_allowed_for_status(status: u16) -> bool {
    !((100..=199).contains(&status) || status == 204 || status == 304)
}

/// Go `http.ResponseWriter`.
pub struct ResponseWriter {
    header: Header,
    wrote: Option<(u16, Header)>,
    body: Vec<u8>,
    content_length: i64,
    written: i64,
    shared: Arc<ConnShared>,
    /// Whether "Connection: close" went into the header snapshot because
    /// the body limit was hit before `WriteHeader`.
    limit_hit_before_header: bool,
    file: Option<FileBody>,
}

/// A body read from a file while it is sent ([`ResponseWriter::send_file`]).
#[derive(Debug, Clone)]
pub struct FileBody {
    pub file: Arc<std::fs::File>,
    pub len: u64,
}

/// How [`Finished`] is delimited on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    /// A Content-Length header names the length.
    Length(u64),
    /// HTTP/1.1 chunked encoding.
    Chunked,
    /// No body (HEAD, 1xx, 204, 304), or the handler's Content-Length
    /// without the body bytes (HEAD).
    NoBody,
    /// The body ends where the connection closes (HTTP/1.0 without a
    /// length), or is shorter than the declared length.
    Close,
}

/// The response as Go would send it.
#[derive(Debug, Clone)]
pub struct Finished {
    pub status: u16,
    /// The headers to send, framing headers included (Content-Length when
    /// Go sends one); not Date or Transfer-Encoding.
    pub header: Header,
    pub body: Vec<u8>,
    /// The body is this file instead.
    pub file: Option<FileBody>,
    pub framing: Framing,
    /// Go `closeAfterReply` from the handler's side.
    pub close: bool,
}

impl Default for ResponseWriter {
    fn default() -> Self {
        ResponseWriter::new()
    }
}

impl ResponseWriter {
    /// A writer not tied to a connection (tests: `httptest.NewRecorder`).
    pub fn new() -> ResponseWriter {
        ResponseWriter::with_shared(Arc::default())
    }

    pub(crate) fn with_shared(shared: Arc<ConnShared>) -> ResponseWriter {
        ResponseWriter {
            header: Header::new(),
            wrote: None,
            body: Vec::new(),
            content_length: -1,
            written: 0,
            shared,
            limit_hit_before_header: false,
            file: None,
        }
    }

    /// A writer for `r` (its body's limit hits close the connection).
    pub fn for_request(r: &Request) -> ResponseWriter {
        ResponseWriter::with_shared(Arc::clone(&r.body.shared))
    }

    /// Go `w.Header()`: the live map (changes after `WriteHeader` are not
    /// sent).
    pub fn header(&mut self) -> &mut Header {
        &mut self.header
    }

    /// Go `w.WriteHeader(code)`.
    pub fn write_header(&mut self, code: u16) {
        if self.wrote.is_some() {
            veer_gocompat::log::printf!("http: superfluous response.WriteHeader call");
            return;
        }
        let mut snapshot = self.header.clone();
        if self.shared.body_limit_hit.load(Ordering::SeqCst) {
            snapshot.set("Connection", "close");
            self.limit_hit_before_header = true;
        }
        let cl = snapshot.get("Content-Length").to_string();
        if !cl.is_empty() {
            match cl.parse::<u64>() {
                Ok(v) if !cl.starts_with('+') => self.content_length = v as i64,
                _ => {
                    veer_gocompat::log::printf!("http: invalid Content-Length of {} sent", veer_gocompat::fmt::quote(&cl));
                    snapshot.del("Content-Length");
                }
            }
        }
        self.wrote = Some((code, snapshot));
    }

    /// Go `w.Write(p)`.
    pub fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.wrote.is_none() {
            self.write_header(200);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let status = self.wrote.as_ref().map(|w| w.0).unwrap_or(200);
        if !body_allowed_for_status(status) {
            return Err(io::Error::other("http: request method or response status code does not allow body"));
        }
        self.written += data.len() as i64;
        if self.content_length != -1 && self.written > self.content_length {
            return Err(io::Error::other("http: wrote more than the declared Content-Length"));
        }
        self.body.extend_from_slice(data);
        Ok(data.len())
    }

    /// Answers 200 with the next `len` bytes of `file` (not in Go), which
    /// are read while they are sent and never held in memory as a whole.
    /// The write timeout then bounds each wait for the client instead of
    /// the whole answer. The handler sets the Content-Type.
    pub fn send_file(&mut self, file: std::fs::File, len: u64) {
        self.header.set("Content-Length", &len.to_string());
        self.write_header(200);
        self.written = len as i64;
        self.file = Some(FileBody { file: Arc::new(file), len });
    }

    /// The file [`ResponseWriter::send_file`] was given.
    pub fn file_body(&self) -> Option<&FileBody> {
        self.file.as_ref()
    }

    /// Puts `body`, the written one encoded as `encoding`, in its place.
    pub(crate) fn replace_body(&mut self, body: Vec<u8>, encoding: &str) {
        let Some((_, header)) = self.wrote.as_mut() else { return };
        header.set("Content-Encoding", encoding);
        header.set("Vary", "Accept-Encoding");
        header.set("Content-Length", &body.len().to_string());
        self.content_length = body.len() as i64;
        self.written = body.len() as i64;
        self.body = body;
    }

    /// Go `io.WriteString(w, s)` / `fmt.Fprint(w, s)`, errors ignored.
    pub fn write_str(&mut self, s: &str) {
        let _ = self.write(s.as_bytes());
    }

    /// Whether `WriteHeader` (or a write) happened.
    pub fn wrote_header(&self) -> bool {
        self.wrote.is_some()
    }

    /// `httptest.ResponseRecorder.Code`: 200 unless a status was written.
    pub fn code(&self) -> u16 {
        self.wrote.as_ref().map(|w| w.0).unwrap_or(200)
    }

    /// `httptest.ResponseRecorder.Body`.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The body as text (tests).
    pub fn body_string(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// `rec.Result().Header`: the header as sent (the snapshot taken at
    /// `WriteHeader`), or the live map before it.
    pub fn result_header(&self) -> &Header {
        match &self.wrote {
            Some((_, h)) => h,
            None => &self.header,
        }
    }

    /// Go's `finishRequest` + `chunkWriter.writeHeader`: the response the
    /// server sends for `method` on a connection speaking HTTP/1.`minor`
    /// (`minor` 1 for HTTP/2).
    pub fn finish(mut self, method: &str, proto_at_least_11: bool) -> Finished {
        if self.wrote.is_none() {
            self.write_header(200);
        }
        let (status, mut header) = self.wrote.take().expect("header written");
        let is_head = method == "HEAD";
        let body_allowed = body_allowed_for_status(status);
        let te = header.get("Transfer-Encoding").to_string();
        let has_te = !te.is_empty();
        let mut close = false;
        let p_len = self.file.as_ref().map_or(self.body.len(), |file| file.len as usize);
        let fits = p_len <= BUFFER_BEFORE_CHUNKING_SIZE;
        // A body that did not fit the buffer was flushed before the
        // handler returned, so its header went out without a length.
        if fits && !has_te && body_allowed && !header.has("Content-Length") && (!is_head || p_len > 0) {
            self.content_length = p_len as i64;
            header.set("Content-Length", &p_len.to_string());
        }
        let has_cl = self.content_length != -1;
        if header.get("Connection") == "close" {
            close = true;
        }
        if self.shared.body_limit_hit.load(Ordering::SeqCst) {
            close = true;
        }
        if body_allowed {
            let has_ce = !header.get("Content-Encoding").is_empty();
            if !has_ce && !header.has("Content-Type") && !has_te && !self.body.is_empty() {
                header.set("Content-Type", detect_content_type(&self.body));
            }
        } else {
            let suppressed: &[&str] = if status == 304 {
                &["Content-Type", "Content-Length", "Transfer-Encoding"]
            } else {
                &["Content-Length", "Transfer-Encoding"]
            };
            for k in suppressed {
                header.del(k);
            }
        }
        let mut chunking = false;
        let mut has_cl = has_cl;
        if has_cl && has_te && te != "identity" {
            header.del("Content-Length");
            has_cl = false;
        }
        if is_head || !body_allowed {
            header.del("Transfer-Encoding");
        } else if has_cl {
            header.del("Transfer-Encoding");
        } else if proto_at_least_11 {
            if has_te && te == "identity" {
                close = true;
                header.del("Transfer-Encoding");
            } else {
                chunking = true;
                header.del("Transfer-Encoding");
            }
        } else {
            close = true;
            header.del("Transfer-Encoding");
        }
        if chunking {
            header.del("Content-Length");
        }
        if close && self.shared.body_limit_hit.load(Ordering::SeqCst) && proto_at_least_11 {
            header.set("Connection", "close");
        }
        // Did not write enough: Go closes the connection after the reply.
        if !is_head && has_cl && body_allowed && self.content_length != self.written {
            close = true;
        }
        let framing = if is_head || !body_allowed {
            Framing::NoBody
        } else if chunking {
            Framing::Chunked
        } else if has_cl {
            if self.content_length as usize == p_len {
                Framing::Length(self.content_length as u64)
            } else {
                Framing::Close
            }
        } else {
            Framing::Close
        };
        let send_body = !is_head && body_allowed;
        let body = if send_body { std::mem::take(&mut self.body) } else { Vec::new() };
        let file = self.file.take().filter(|_| send_body);
        let _ = self.limit_hit_before_header;
        Finished { status, header, body, file, framing, close }
    }
}

impl io::Write for ResponseWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        ResponseWriter::write(self, buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_bodies_get_a_length_and_a_sniffed_type() {
        let mut w = ResponseWriter::new();
        w.write_str("<html><body>hi</body></html>");
        let f = w.finish("GET", true);
        assert_eq!(f.status, 200);
        assert_eq!(f.header.get("Content-Type"), "text/html; charset=utf-8");
        assert_eq!(f.header.get("Content-Length"), "28");
        assert_eq!(f.framing, Framing::Length(28));
    }

    #[test]
    fn large_bodies_are_chunked_and_head_keeps_no_body() {
        let mut w = ResponseWriter::new();
        w.header().set("Content-Type", "application/json");
        w.write(&vec![b'a'; 3000]).unwrap();
        let f = w.finish("GET", true);
        assert_eq!(f.framing, Framing::Chunked);
        assert!(!f.header.has("Content-Length"));
        let mut w = ResponseWriter::new();
        w.write_str("hello");
        let f = w.finish("HEAD", true);
        assert_eq!((f.framing, f.header.get("Content-Length"), f.body.len()), (Framing::NoBody, "5", 0));
        let mut w = ResponseWriter::new();
        w.write_header(304);
        let f = w.finish("GET", true);
        assert!(!f.header.has("Content-Length") && f.framing == Framing::NoBody);
        let mut w = ResponseWriter::new();
        w.header().set("X", "1");
        w.write_header(201);
        w.header().set("Y", "2");
        assert_eq!(w.result_header().get("Y"), "");
        let f = w.finish("GET", true);
        assert_eq!((f.status, f.header.get("Content-Length")), (201, "0"));
    }
}
