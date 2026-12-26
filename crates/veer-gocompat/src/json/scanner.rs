//! Port of encoding/json scanner.go: the byte-at-a-time JSON state machine
//! behind Valid, Compact, Indent, Unmarshal's syntax check and the
//! streaming Decoder, with Go's SyntaxError texts.

use super::error::Error;

pub(crate) const SCAN_CONTINUE: u8 = 0;
pub(crate) const SCAN_BEGIN_LITERAL: u8 = 1;
pub(crate) const SCAN_BEGIN_OBJECT: u8 = 2;
pub(crate) const SCAN_OBJECT_KEY: u8 = 3;
pub(crate) const SCAN_OBJECT_VALUE: u8 = 4;
pub(crate) const SCAN_END_OBJECT: u8 = 5;
pub(crate) const SCAN_BEGIN_ARRAY: u8 = 6;
pub(crate) const SCAN_ARRAY_VALUE: u8 = 7;
pub(crate) const SCAN_END_ARRAY: u8 = 8;
pub(crate) const SCAN_SKIP_SPACE: u8 = 9;
pub(crate) const SCAN_END: u8 = 10;
pub(crate) const SCAN_ERROR: u8 = 11;

const PARSE_OBJECT_KEY: u8 = 0;
const PARSE_OBJECT_VALUE: u8 = 1;
const PARSE_ARRAY_VALUE: u8 = 2;

/// Go allows 10000 levels: its stacks grow. Here the decoder recurses on a
/// thread's fixed stack, and a request nested about 6000 deep ended the
/// process. serde_json, which the plugins read their data with, stops at the
/// same depth.
pub(crate) const MAX_NESTING_DEPTH: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    BeginValue,
    BeginValueOrEmpty,
    BeginStringOrEmpty,
    BeginString,
    EndValue,
    EndTop,
    InString,
    InStringEsc,
    InStringEscU,
    InStringEscU1,
    InStringEscU12,
    InStringEscU123,
    Neg,
    One,
    Zero,
    Dot,
    Dot0,
    E,
    ESign,
    E0,
    T,
    Tr,
    Tru,
    F,
    Fa,
    Fal,
    Fals,
    N,
    Nu,
    Nul,
    Error,
}

#[derive(Debug, Clone)]
pub(crate) struct Scanner {
    step: State,
    pub(crate) end_top: bool,
    parse_state: Vec<u8>,
    err: Option<(String, i64)>,
    /// Total bytes consumed, updated by the caller (Go's scanner.bytes).
    pub(crate) bytes: i64,
}

pub(crate) fn is_space(c: u8) -> bool {
    c <= b' ' && (c == b' ' || c == b'\t' || c == b'\r' || c == b'\n')
}

/// Go `quoteChar`: the byte as a quoted character for error messages.
pub(crate) fn quote_char(c: u8) -> String {
    if c == b'\'' {
        return r"'\''".to_string();
    }
    if c == b'"' {
        return "'\"'".to_string();
    }
    // strconv.Quote(string(rune(c))) without the surrounding quotes.
    let q = crate::fmt::quote_rune(c as u32);
    let inner = &q[1..q.len() - 1];
    // quote_rune escapes '\'' but not '"'; neither reaches here.
    format!("'{inner}'")
}

impl Scanner {
    pub(crate) fn new() -> Scanner {
        Scanner { step: State::BeginValue, end_top: false, parse_state: Vec::new(), err: None, bytes: 0 }
    }

    pub(crate) fn reset(&mut self) {
        self.step = State::BeginValue;
        self.parse_state.clear();
        self.err = None;
        self.end_top = false;
    }

    pub(crate) fn take_error(&mut self) -> Error {
        match self.err.clone() {
            Some((msg, off)) => Error::syntax(msg, off),
            None => Error::syntax("unexpected end of JSON input", self.bytes),
        }
    }

    /// Go `scanner.eof`.
    pub(crate) fn eof(&mut self) -> u8 {
        if self.err.is_some() {
            return SCAN_ERROR;
        }
        if self.end_top {
            return SCAN_END;
        }
        self.step(b' ');
        if self.end_top {
            return SCAN_END;
        }
        if self.err.is_none() {
            self.err = Some(("unexpected end of JSON input".to_string(), self.bytes));
        }
        SCAN_ERROR
    }

    fn error(&mut self, c: u8, context: &str) -> u8 {
        self.step = State::Error;
        self.err = Some((format!("invalid character {} {}", quote_char(c), context), self.bytes));
        SCAN_ERROR
    }

    fn push_parse_state(&mut self, c: u8, new_state: u8, success: u8) -> u8 {
        self.parse_state.push(new_state);
        if self.parse_state.len() <= MAX_NESTING_DEPTH {
            return success;
        }
        self.error(c, "exceeded max depth")
    }

    fn pop_parse_state(&mut self) {
        self.parse_state.pop();
        if self.parse_state.is_empty() {
            self.step = State::EndTop;
            self.end_top = true;
        } else {
            self.step = State::EndValue;
        }
    }

    /// Feeds one byte (Go `scan.step(scan, c)`).
    pub(crate) fn step(&mut self, c: u8) -> u8 {
        match self.step {
            State::BeginValue => self.state_begin_value(c),
            State::BeginValueOrEmpty => {
                if is_space(c) {
                    return SCAN_SKIP_SPACE;
                }
                if c == b']' {
                    return self.state_end_value(c);
                }
                self.state_begin_value(c)
            }
            State::BeginStringOrEmpty => {
                if is_space(c) {
                    return SCAN_SKIP_SPACE;
                }
                if c == b'}' {
                    let n = self.parse_state.len();
                    self.parse_state[n - 1] = PARSE_OBJECT_VALUE;
                    return self.state_end_value(c);
                }
                self.state_begin_string(c)
            }
            State::BeginString => self.state_begin_string(c),
            State::EndValue => self.state_end_value(c),
            State::EndTop => self.state_end_top(c),
            State::InString => {
                if c == b'"' {
                    self.step = State::EndValue;
                    return SCAN_CONTINUE;
                }
                if c == b'\\' {
                    self.step = State::InStringEsc;
                    return SCAN_CONTINUE;
                }
                if c < 0x20 {
                    return self.error(c, "in string literal");
                }
                SCAN_CONTINUE
            }
            State::InStringEsc => match c {
                b'b' | b'f' | b'n' | b'r' | b't' | b'\\' | b'/' | b'"' => {
                    self.step = State::InString;
                    SCAN_CONTINUE
                }
                b'u' => {
                    self.step = State::InStringEscU;
                    SCAN_CONTINUE
                }
                _ => self.error(c, "in string escape code"),
            },
            State::InStringEscU | State::InStringEscU1 | State::InStringEscU12 | State::InStringEscU123 => {
                if c.is_ascii_hexdigit() {
                    self.step = match self.step {
                        State::InStringEscU => State::InStringEscU1,
                        State::InStringEscU1 => State::InStringEscU12,
                        State::InStringEscU12 => State::InStringEscU123,
                        _ => State::InString,
                    };
                    return SCAN_CONTINUE;
                }
                self.error(c, "in \\u hexadecimal character escape")
            }
            State::Neg => {
                if c == b'0' {
                    self.step = State::Zero;
                    return SCAN_CONTINUE;
                }
                if (b'1'..=b'9').contains(&c) {
                    self.step = State::One;
                    return SCAN_CONTINUE;
                }
                self.error(c, "in numeric literal")
            }
            State::One => {
                if c.is_ascii_digit() {
                    self.step = State::One;
                    return SCAN_CONTINUE;
                }
                self.state_zero(c)
            }
            State::Zero => self.state_zero(c),
            State::Dot => {
                if c.is_ascii_digit() {
                    self.step = State::Dot0;
                    return SCAN_CONTINUE;
                }
                self.error(c, "after decimal point in numeric literal")
            }
            State::Dot0 => {
                if c.is_ascii_digit() {
                    return SCAN_CONTINUE;
                }
                if c == b'e' || c == b'E' {
                    self.step = State::E;
                    return SCAN_CONTINUE;
                }
                self.state_end_value(c)
            }
            State::E => {
                if c == b'+' || c == b'-' {
                    self.step = State::ESign;
                    return SCAN_CONTINUE;
                }
                self.state_e_sign(c)
            }
            State::ESign => self.state_e_sign(c),
            State::E0 => {
                if c.is_ascii_digit() {
                    return SCAN_CONTINUE;
                }
                self.state_end_value(c)
            }
            State::T => self.literal_byte(c, b'r', State::Tr, "in literal true (expecting 'r')"),
            State::Tr => self.literal_byte(c, b'u', State::Tru, "in literal true (expecting 'u')"),
            State::Tru => self.literal_byte(c, b'e', State::EndValue, "in literal true (expecting 'e')"),
            State::F => self.literal_byte(c, b'a', State::Fa, "in literal false (expecting 'a')"),
            State::Fa => self.literal_byte(c, b'l', State::Fal, "in literal false (expecting 'l')"),
            State::Fal => self.literal_byte(c, b's', State::Fals, "in literal false (expecting 's')"),
            State::Fals => self.literal_byte(c, b'e', State::EndValue, "in literal false (expecting 'e')"),
            State::N => self.literal_byte(c, b'u', State::Nu, "in literal null (expecting 'u')"),
            State::Nu => self.literal_byte(c, b'l', State::Nul, "in literal null (expecting 'l')"),
            State::Nul => self.literal_byte(c, b'l', State::EndValue, "in literal null (expecting 'l')"),
            State::Error => SCAN_ERROR,
        }
    }

    fn literal_byte(&mut self, c: u8, want: u8, next: State, context: &str) -> u8 {
        if c == want {
            self.step = next;
            return SCAN_CONTINUE;
        }
        self.error(c, context)
    }

    fn state_begin_value(&mut self, c: u8) -> u8 {
        if is_space(c) {
            return SCAN_SKIP_SPACE;
        }
        match c {
            b'{' => {
                self.step = State::BeginStringOrEmpty;
                self.push_parse_state(c, PARSE_OBJECT_KEY, SCAN_BEGIN_OBJECT)
            }
            b'[' => {
                self.step = State::BeginValueOrEmpty;
                self.push_parse_state(c, PARSE_ARRAY_VALUE, SCAN_BEGIN_ARRAY)
            }
            b'"' => {
                self.step = State::InString;
                SCAN_BEGIN_LITERAL
            }
            b'-' => {
                self.step = State::Neg;
                SCAN_BEGIN_LITERAL
            }
            b'0' => {
                self.step = State::Zero;
                SCAN_BEGIN_LITERAL
            }
            b't' => {
                self.step = State::T;
                SCAN_BEGIN_LITERAL
            }
            b'f' => {
                self.step = State::F;
                SCAN_BEGIN_LITERAL
            }
            b'n' => {
                self.step = State::N;
                SCAN_BEGIN_LITERAL
            }
            b'1'..=b'9' => {
                self.step = State::One;
                SCAN_BEGIN_LITERAL
            }
            _ => self.error(c, "looking for beginning of value"),
        }
    }

    fn state_begin_string(&mut self, c: u8) -> u8 {
        if is_space(c) {
            return SCAN_SKIP_SPACE;
        }
        if c == b'"' {
            self.step = State::InString;
            return SCAN_BEGIN_LITERAL;
        }
        self.error(c, "looking for beginning of object key string")
    }

    /// Go `stateEndValue`; also used by the Decoder (`stateEndValue(&scan, ' ')`).
    pub(crate) fn state_end_value(&mut self, c: u8) -> u8 {
        let n = self.parse_state.len();
        if n == 0 {
            self.step = State::EndTop;
            self.end_top = true;
            return self.state_end_top(c);
        }
        if is_space(c) {
            self.step = State::EndValue;
            return SCAN_SKIP_SPACE;
        }
        match self.parse_state[n - 1] {
            PARSE_OBJECT_KEY => {
                if c == b':' {
                    self.parse_state[n - 1] = PARSE_OBJECT_VALUE;
                    self.step = State::BeginValue;
                    return SCAN_OBJECT_KEY;
                }
                self.error(c, "after object key")
            }
            PARSE_OBJECT_VALUE => {
                if c == b',' {
                    self.parse_state[n - 1] = PARSE_OBJECT_KEY;
                    self.step = State::BeginString;
                    return SCAN_OBJECT_VALUE;
                }
                if c == b'}' {
                    self.pop_parse_state();
                    return SCAN_END_OBJECT;
                }
                self.error(c, "after object key:value pair")
            }
            PARSE_ARRAY_VALUE => {
                if c == b',' {
                    self.step = State::BeginValue;
                    return SCAN_ARRAY_VALUE;
                }
                if c == b']' {
                    self.pop_parse_state();
                    return SCAN_END_ARRAY;
                }
                self.error(c, "after array element")
            }
            _ => self.error(c, ""),
        }
    }

    fn state_end_top(&mut self, c: u8) -> u8 {
        if !is_space(c) {
            self.error(c, "after top-level value");
        }
        SCAN_END
    }

    fn state_zero(&mut self, c: u8) -> u8 {
        if c == b'.' {
            self.step = State::Dot;
            return SCAN_CONTINUE;
        }
        if c == b'e' || c == b'E' {
            self.step = State::E;
            return SCAN_CONTINUE;
        }
        self.state_end_value(c)
    }

    fn state_e_sign(&mut self, c: u8) -> u8 {
        if c.is_ascii_digit() {
            self.step = State::E0;
            return SCAN_CONTINUE;
        }
        self.error(c, "in exponent of numeric literal")
    }
}

/// Go `checkValid`: nil or the SyntaxError for `data`.
pub(crate) fn check_valid(data: &[u8], scan: &mut Scanner) -> Result<(), Error> {
    scan.reset();
    for &c in data {
        scan.bytes += 1;
        if scan.step(c) == SCAN_ERROR {
            return Err(scan.take_error());
        }
    }
    if scan.eof() == SCAN_ERROR {
        return Err(scan.take_error());
    }
    Ok(())
}
