//! Port of encoding/json stream.go: [`Encoder`], [`Decoder`] (with
//! `Token`, `More`, `Buffered`, `InputOffset`) and [`Token`].

use std::io::{self, Read, Write};

use super::decode::{DecodeState, Unmarshal};
use super::encode::{EncodeState, Marshal};
use super::error::{Error, Result};
use super::scanner::{
    is_space, quote_char, Scanner, SCAN_END, SCAN_END_ARRAY, SCAN_END_OBJECT, SCAN_ERROR,
};
use super::value::{GoValue, Number};

/// Go `json.Encoder`.
pub struct Encoder<W: Write> {
    w: W,
    err: Option<(io::ErrorKind, String)>,
    escape_html: bool,
    indent_prefix: String,
    indent_value: String,
}

impl<W: Write> Encoder<W> {
    pub fn new(w: W) -> Encoder<W> {
        Encoder { w, err: None, escape_html: true, indent_prefix: String::new(), indent_value: String::new() }
    }

    /// `SetIndent`.
    pub fn set_indent(&mut self, prefix: &str, indent: &str) {
        self.indent_prefix = prefix.to_string();
        self.indent_value = indent.to_string();
    }

    /// `SetEscapeHTML`.
    pub fn set_escape_html(&mut self, on: bool) {
        self.escape_html = on;
    }

    /// `Encode`: the JSON of `v` followed by a newline, in one write.
    pub fn encode<T: Marshal + ?Sized>(&mut self, v: &T) -> Result<()> {
        if let Some((kind, msg)) = &self.err {
            return Err(Error::Io(io::Error::new(*kind, msg.clone())));
        }
        let mut e = EncodeState::new(self.escape_html);
        v.marshal_json(&mut e)?;
        let mut b = e.into_bytes();
        b.push(b'\n');
        if !self.indent_prefix.is_empty() || !self.indent_value.is_empty() {
            let mut out = Vec::with_capacity(b.len() * 2);
            super::indent::indent(&mut out, &b, &self.indent_prefix, &self.indent_value)?;
            b = out;
        }
        if let Err(err) = self.w.write_all(&b) {
            self.err = Some((err.kind(), err.to_string()));
            return Err(Error::Io(err));
        }
        Ok(())
    }

    pub fn get_ref(&self) -> &W {
        &self.w
    }

    pub fn into_inner(self) -> W {
        self.w
    }
}

/// A token from [`Decoder::token`] (Go `json.Token`).
#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    /// `json.Delim`: one of `[ ] { }`.
    Delim(char),
    Bool(bool),
    /// float64 (default).
    Float(f64),
    /// json.Number (UseNumber).
    Number(Number),
    String(String),
    Null,
}

const TOKEN_TOP_VALUE: u8 = 0;
const TOKEN_ARRAY_START: u8 = 1;
const TOKEN_ARRAY_VALUE: u8 = 2;
const TOKEN_ARRAY_COMMA: u8 = 3;
const TOKEN_OBJECT_START: u8 = 4;
const TOKEN_OBJECT_KEY: u8 = 5;
const TOKEN_OBJECT_COLON: u8 = 6;
const TOKEN_OBJECT_VALUE: u8 = 7;
const TOKEN_OBJECT_COMMA: u8 = 8;

#[derive(Debug, Clone)]
enum StickyError {
    Syntax(String, i64),
    Eof,
    UnexpectedEof,
    Io(io::ErrorKind, String),
}

impl StickyError {
    fn to_error(&self) -> Error {
        match self {
            StickyError::Syntax(m, o) => Error::Syntax { msg: m.clone(), offset: *o },
            StickyError::Eof => Error::Eof,
            StickyError::UnexpectedEof => Error::UnexpectedEof,
            StickyError::Io(k, m) => Error::Io(io::Error::new(*k, m.clone())),
        }
    }

    fn from_error(err: &Error) -> StickyError {
        match err {
            Error::Syntax { msg, offset } => StickyError::Syntax(msg.clone(), *offset),
            Error::Eof => StickyError::Eof,
            Error::UnexpectedEof => StickyError::UnexpectedEof,
            Error::Io(e) => StickyError::Io(e.kind(), e.to_string()),
            other => StickyError::Io(io::ErrorKind::Other, other.to_string()),
        }
    }
}

/// Go `json.Decoder`.
pub struct Decoder<R: Read> {
    r: R,
    buf: Vec<u8>,
    scanp: usize,
    scanned: i64,
    scan: Scanner,
    err: Option<StickyError>,
    token_state: u8,
    token_stack: Vec<u8>,
    use_number: bool,
    disallow_unknown_fields: bool,
}

/// Result of one read: data, EOF, or an error.
enum ReadErr {
    Eof,
    Io(io::Error),
}

impl<R: Read> Decoder<R> {
    pub fn new(r: R) -> Decoder<R> {
        Decoder {
            r,
            buf: Vec::new(),
            scanp: 0,
            scanned: 0,
            scan: Scanner::new(),
            err: None,
            token_state: TOKEN_TOP_VALUE,
            token_stack: Vec::new(),
            use_number: false,
            disallow_unknown_fields: false,
        }
    }

    /// `UseNumber`.
    pub fn use_number(&mut self) {
        self.use_number = true;
    }

    /// `DisallowUnknownFields`.
    pub fn disallow_unknown_fields(&mut self) {
        self.disallow_unknown_fields = true;
    }

    /// `Decode`: reads the next JSON value and stores it in `v`.
    pub fn decode<T: Unmarshal + ?Sized>(&mut self, v: &mut T) -> Result<()> {
        if let Some(err) = &self.err {
            return Err(err.to_error());
        }
        self.token_prepare_for_decode()?;
        if !self.token_value_allowed() {
            return Err(Error::syntax("not at beginning of value", self.input_offset()));
        }
        let n = self.read_value()?;
        let data = &self.buf[self.scanp..self.scanp + n];
        let res = DecodeState::new(data, self.use_number, self.disallow_unknown_fields).run(v);
        self.scanp += n;
        self.token_value_end();
        res
    }

    /// `Buffered`: the data read but not yet decoded.
    pub fn buffered(&self) -> &[u8] {
        &self.buf[self.scanp..]
    }

    /// `InputOffset`.
    pub fn input_offset(&self) -> i64 {
        self.scanned + self.scanp as i64
    }

    fn read_value(&mut self) -> Result<usize> {
        self.scan.reset();
        let mut scanp = self.scanp;
        let mut err: Option<ReadErr> = None;
        'input: loop {
            while scanp < self.buf.len() {
                let c = self.buf[scanp];
                self.scan.bytes += 1;
                match self.scan.step(c) {
                    SCAN_END => {
                        self.scan.bytes -= 1;
                        break 'input;
                    }
                    SCAN_END_OBJECT | SCAN_END_ARRAY => {
                        if self.scan.state_end_value(b' ') == SCAN_END {
                            scanp += 1;
                            break 'input;
                        }
                    }
                    SCAN_ERROR => {
                        let e = self.scan.take_error();
                        self.err = Some(StickyError::from_error(&e));
                        return Err(e);
                    }
                    _ => {}
                }
                scanp += 1;
            }
            if let Some(read_err) = err.take() {
                let e = match read_err {
                    ReadErr::Eof => {
                        if self.scan.step(b' ') == SCAN_END {
                            break 'input;
                        }
                        if self.buf.iter().any(|&c| !is_space(c)) {
                            Error::UnexpectedEof
                        } else {
                            Error::Eof
                        }
                    }
                    ReadErr::Io(e) => Error::Io(e),
                };
                self.err = Some(StickyError::from_error(&e));
                return Err(e);
            }
            let n = scanp - self.scanp;
            err = self.refill();
            scanp = self.scanp + n;
        }
        Ok(scanp - self.scanp)
    }

    fn refill(&mut self) -> Option<ReadErr> {
        if self.scanp > 0 {
            self.scanned += self.scanp as i64;
            self.buf.drain(..self.scanp);
            self.scanp = 0;
        }
        const MIN_READ: usize = 512;
        let len = self.buf.len();
        if self.buf.capacity() - len < MIN_READ {
            self.buf.reserve(self.buf.capacity() + MIN_READ);
        }
        let cap = self.buf.capacity();
        self.buf.resize(cap, 0);
        loop {
            match self.r.read(&mut self.buf[len..]) {
                Ok(0) => {
                    self.buf.truncate(len);
                    return Some(ReadErr::Eof);
                }
                Ok(n) => {
                    self.buf.truncate(len + n);
                    return None;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.buf.truncate(len);
                    return Some(ReadErr::Io(e));
                }
            }
        }
    }

    fn peek(&mut self) -> Result<u8> {
        let mut err: Option<ReadErr> = None;
        loop {
            for i in self.scanp..self.buf.len() {
                let c = self.buf[i];
                if is_space(c) {
                    continue;
                }
                self.scanp = i;
                return Ok(c);
            }
            if let Some(e) = err.take() {
                return Err(match e {
                    ReadErr::Eof => Error::Eof,
                    ReadErr::Io(e) => Error::Io(e),
                });
            }
            err = self.refill();
        }
    }

    fn token_prepare_for_decode(&mut self) -> Result<()> {
        match self.token_state {
            TOKEN_ARRAY_COMMA => {
                let c = self.peek()?;
                if c != b',' {
                    return Err(Error::syntax("expected comma after array element", self.input_offset()));
                }
                self.scanp += 1;
                self.token_state = TOKEN_ARRAY_VALUE;
            }
            TOKEN_OBJECT_COLON => {
                let c = self.peek()?;
                if c != b':' {
                    return Err(Error::syntax("expected colon after object key", self.input_offset()));
                }
                self.scanp += 1;
                self.token_state = TOKEN_OBJECT_VALUE;
            }
            _ => {}
        }
        Ok(())
    }

    fn token_value_allowed(&self) -> bool {
        matches!(self.token_state, TOKEN_TOP_VALUE | TOKEN_ARRAY_START | TOKEN_ARRAY_VALUE | TOKEN_OBJECT_VALUE)
    }

    fn token_value_end(&mut self) {
        match self.token_state {
            TOKEN_ARRAY_START | TOKEN_ARRAY_VALUE => self.token_state = TOKEN_ARRAY_COMMA,
            TOKEN_OBJECT_VALUE => self.token_state = TOKEN_OBJECT_COMMA,
            _ => {}
        }
    }

    /// `Token`.
    pub fn token(&mut self) -> Result<Token> {
        loop {
            let c = self.peek()?;
            match c {
                b'[' => {
                    if !self.token_value_allowed() {
                        return Err(self.token_error(c));
                    }
                    self.scanp += 1;
                    self.token_stack.push(self.token_state);
                    self.token_state = TOKEN_ARRAY_START;
                    return Ok(Token::Delim('['));
                }
                b']' => {
                    if self.token_state != TOKEN_ARRAY_START && self.token_state != TOKEN_ARRAY_COMMA {
                        return Err(self.token_error(c));
                    }
                    self.scanp += 1;
                    self.token_state = self.token_stack.pop().unwrap_or(TOKEN_TOP_VALUE);
                    self.token_value_end();
                    return Ok(Token::Delim(']'));
                }
                b'{' => {
                    if !self.token_value_allowed() {
                        return Err(self.token_error(c));
                    }
                    self.scanp += 1;
                    self.token_stack.push(self.token_state);
                    self.token_state = TOKEN_OBJECT_START;
                    return Ok(Token::Delim('{'));
                }
                b'}' => {
                    if self.token_state != TOKEN_OBJECT_START && self.token_state != TOKEN_OBJECT_COMMA {
                        return Err(self.token_error(c));
                    }
                    self.scanp += 1;
                    self.token_state = self.token_stack.pop().unwrap_or(TOKEN_TOP_VALUE);
                    self.token_value_end();
                    return Ok(Token::Delim('}'));
                }
                b':' => {
                    if self.token_state != TOKEN_OBJECT_COLON {
                        return Err(self.token_error(c));
                    }
                    self.scanp += 1;
                    self.token_state = TOKEN_OBJECT_VALUE;
                    continue;
                }
                b',' => {
                    if self.token_state == TOKEN_ARRAY_COMMA {
                        self.scanp += 1;
                        self.token_state = TOKEN_ARRAY_VALUE;
                        continue;
                    }
                    if self.token_state == TOKEN_OBJECT_COMMA {
                        self.scanp += 1;
                        self.token_state = TOKEN_OBJECT_KEY;
                        continue;
                    }
                    return Err(self.token_error(c));
                }
                b'"' if self.token_state == TOKEN_OBJECT_START || self.token_state == TOKEN_OBJECT_KEY => {
                    let mut x = String::new();
                    let old = self.token_state;
                    self.token_state = TOKEN_TOP_VALUE;
                    let res = self.decode(&mut x);
                    self.token_state = old;
                    res?;
                    self.token_state = TOKEN_OBJECT_COLON;
                    return Ok(Token::String(x));
                }
                _ => {
                    if !self.token_value_allowed() {
                        return Err(self.token_error(c));
                    }
                    let mut x = GoValue::Nil;
                    self.decode(&mut x)?;
                    return Ok(match x {
                        GoValue::Nil => Token::Null,
                        GoValue::Bool(b) => Token::Bool(b),
                        GoValue::Float(f) => Token::Float(f),
                        GoValue::Number(n) => Token::Number(n),
                        GoValue::String(s) => Token::String(s),
                        _ => Token::Null,
                    });
                }
            }
        }
    }

    fn token_error(&self, c: u8) -> Error {
        let context = match self.token_state {
            TOKEN_TOP_VALUE | TOKEN_ARRAY_START | TOKEN_ARRAY_VALUE | TOKEN_OBJECT_VALUE => " looking for beginning of value",
            TOKEN_ARRAY_COMMA => " after array element",
            TOKEN_OBJECT_KEY => " looking for beginning of object key string",
            TOKEN_OBJECT_COLON => " after object key",
            TOKEN_OBJECT_COMMA => " after object key:value pair",
            _ => "",
        };
        Error::syntax(format!("invalid character {}{}", quote_char(c), context), self.input_offset())
    }

    /// `More`: whether another element or member follows.
    pub fn more(&mut self) -> bool {
        matches!(self.peek(), Ok(c) if c != b']' && c != b'}')
    }

    pub fn get_ref(&self) -> &R {
        &self.r
    }
}

/// Go's `decodeJSONRequestBody`-style strict decode helper: one value with
/// `DisallowUnknownFields` (and optional UseNumber), then a second Decode
/// into `struct{}` must report EOF. Returns the errors Go code sees
/// (`unexpected trailing json payload` is left to callers).
pub fn decode_single<T: Unmarshal + ?Sized, R: Read>(dec: &mut Decoder<R>, v: &mut T) -> Result<bool> {
    dec.decode(v)?;
    let mut rest = super::EmptyStruct;
    match dec.decode(&mut rest) {
        Err(e) if e.is_eof() => Ok(true),
        Err(e) => Err(e),
        Ok(()) => Ok(false),
    }
}
