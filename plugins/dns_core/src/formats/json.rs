//! sing-box rule sets in their JSON form, read byte by byte: no text is
//! kept, however large the file is.
//!
//! The names of a rule count when the name alone decides it. Other things
//! about the destination (`domain_keyword`, `domain_regex`, `ip_cidr`) are
//! alternatives to the names and left out; any further condition, `invert`
//! or a logical `and` leaves out the whole rule.

use super::{Found, Result};

const MAX_DEPTH: usize = 64;
/// A longer string is no name; it is read without being kept.
const MAX_STRING: usize = 1024;
/// Stands in a string for a character that no name has.
const NO_NAME: u8 = 0xff;

const INVALID: &str = "the list is not valid JSON";

/// What the value of a key of a rule is for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Item {
    Domain,
    Suffix,
    /// An alternative to the names that cannot be used here.
    Unusable,
    Type,
    Mode,
    Invert,
    Rules,
    #[default]
    Other,
}

#[derive(Debug)]
struct Rule {
    mark: (usize, u64),
    logical: bool,
    or: bool,
    invert: bool,
    /// It has rules of its own.
    nested: bool,
    /// A condition besides the destination.
    further: bool,
}

/// What an open object or array is.
#[derive(Debug)]
enum What {
    File,
    Rules,
    Rule(Rule),
    Strings(Item),
    Other,
}

#[derive(Debug)]
struct Level {
    object: bool,
    what: What,
    /// In an object: the key whose value is being read.
    key: Item,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Value,
    /// A value, or the end of the array.
    Element,
    /// A key, or the end of the object.
    Key,
    Colon,
    /// A comma, or the end of the array or object.
    Comma,
    Done,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Token {
    #[default]
    None,
    String,
    Escape,
    /// The digits of `\u….` read so far and their value.
    Unicode(u8, u32),
    /// A number, `true`, `false` or `null`.
    Word,
}

#[derive(Default)]
pub struct Json {
    levels: Vec<Level>,
    state: State,
    token: Token,
    text: Vec<u8>,
    /// The file has `rules`.
    rules: bool,
}

impl Json {
    pub fn feed(&mut self, part: &[u8], found: &mut Found) -> Result<()> {
        part.iter().try_for_each(|byte| self.byte(*byte, found))
    }

    pub fn finish(&self) -> Result<()> {
        if self.state != State::Done {
            return Err("the JSON list ends early".to_string());
        }
        if !self.rules {
            return Err("the JSON file has no rules: it is not a sing-box rule set".to_string());
        }
        Ok(())
    }

    fn byte(&mut self, byte: u8, found: &mut Found) -> Result<()> {
        match self.token {
            Token::String => match byte {
                b'"' => {
                    self.token = Token::None;
                    return self.string(found);
                }
                b'\\' => self.token = Token::Escape,
                0..=0x1f => return Err(INVALID.to_string()),
                _ => self.put(byte),
            },
            Token::Escape => {
                self.token = Token::String;
                match byte {
                    b'"' | b'\\' | b'/' => self.put(byte),
                    b'b' | b'f' | b'n' | b'r' | b't' => self.put(NO_NAME),
                    b'u' => self.token = Token::Unicode(0, 0),
                    _ => return Err(INVALID.to_string()),
                }
            }
            Token::Unicode(digits, value) => {
                let value = value << 4 | (byte as char).to_digit(16).ok_or(INVALID)?;
                if digits < 3 {
                    self.token = Token::Unicode(digits + 1, value);
                } else {
                    self.token = Token::String;
                    self.put(u8::try_from(value).ok().filter(u8::is_ascii_graphic).unwrap_or(NO_NAME));
                }
            }
            Token::Word if byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.') => self.put(byte),
            Token::Word => {
                self.token = Token::None;
                self.word()?;
                return self.mark(byte, found);
            }
            Token::None => return self.mark(byte, found),
        }
        Ok(())
    }

    fn put(&mut self, byte: u8) {
        if self.text.len() <= MAX_STRING {
            self.text.push(byte);
        }
    }

    /// A byte outside strings and words.
    fn mark(&mut self, byte: u8, found: &mut Found) -> Result<()> {
        match (byte, self.state) {
            (b' ' | b'\t' | b'\r' | b'\n', _) => {}
            (b'{' | b'[', State::Value | State::Element) => return self.open(byte == b'{', found),
            (b'}', State::Key | State::Comma) if self.object() == Some(true) => self.close(found),
            (b']', State::Element | State::Comma) if self.object() == Some(false) => self.close(found),
            (b':', State::Colon) => self.state = State::Value,
            (b',', State::Comma) => self.state = if self.object() == Some(true) { State::Key } else { State::Element },
            (b'"', State::Value | State::Element | State::Key) => {
                self.text.clear();
                self.token = Token::String;
            }
            (b'-' | b'0'..=b'9' | b't' | b'f' | b'n', State::Value | State::Element) => {
                self.text.clear();
                self.text.push(byte);
                self.token = Token::Word;
            }
            _ => return Err(INVALID.to_string()),
        }
        Ok(())
    }

    /// Whether the innermost level is an object; `None` outside the file's.
    fn object(&self) -> Option<bool> {
        self.levels.last().map(|level| level.object)
    }

    fn open(&mut self, object: bool, found: &Found) -> Result<()> {
        if self.levels.len() >= MAX_DEPTH {
            return Err("the JSON list is nested too deep".to_string());
        }
        let what = match self.levels.last_mut() {
            None if object => What::File,
            None => return Err("the JSON file is not a sing-box rule set".to_string()),
            Some(Level { what: What::File, key: Item::Rules, .. }) if !object => {
                self.rules = true;
                What::Rules
            }
            Some(Level { what: What::Rules, .. }) if object => {
                What::Rule(Rule { mark: found.mark(), logical: false, or: false, invert: false, nested: false, further: false })
            }
            Some(Level { what: What::Rule(rule), key, .. }) => match key {
                Item::Rules if !object => {
                    rule.nested = true;
                    What::Rules
                }
                Item::Domain | Item::Suffix | Item::Unusable if !object => What::Strings(*key),
                _ => {
                    rule.further = true;
                    What::Other
                }
            },
            Some(_) => What::Other,
        };
        self.levels.push(Level { object, what, key: Item::Other });
        self.state = if object { State::Key } else { State::Element };
        Ok(())
    }

    fn close(&mut self, found: &mut Found) {
        if let Some(Level { what: What::Rule(rule), .. }) = self.levels.pop() {
            let decides = if rule.logical { rule.or } else { !rule.nested };
            if rule.further || rule.invert || !decides {
                found.take_back(rule.mark);
            }
        }
        self.value_ended();
    }

    fn value_ended(&mut self) {
        self.state = if self.levels.is_empty() { State::Done } else { State::Comma };
    }

    /// A string is whole: a key or a value.
    fn string(&mut self, found: &mut Found) -> Result<()> {
        let text = self.text.as_slice();
        if self.state == State::Key {
            let Some(level) = self.levels.last_mut() else { return Err(INVALID.to_string()) };
            level.key = match text {
                b"rules" => Item::Rules,
                b"type" => Item::Type,
                b"mode" => Item::Mode,
                b"invert" => Item::Invert,
                b"domain" => Item::Domain,
                b"domain_suffix" => Item::Suffix,
                b"domain_keyword" | b"domain_regex" | b"ip_cidr" => Item::Unusable,
                _ => Item::Other,
            };
            if let (What::Rule(rule), Item::Other) = (&mut level.what, level.key) {
                rule.further = true;
            }
            self.state = State::Colon;
            return Ok(());
        }
        let item = match self.levels.last_mut() {
            Some(Level { what: What::Strings(item), .. }) => *item,
            Some(Level { what: What::Rule(rule), key, .. }) => {
                match key {
                    Item::Type => rule.logical = text == b"logical",
                    Item::Mode => rule.or = text == b"or",
                    _ => {}
                }
                *key
            }
            Some(_) => Item::Other,
            None => return Err("the JSON file is not a sing-box rule set".to_string()),
        };
        match item {
            Item::Domain => found.add(text, false),
            // `.example.com`: what is under the name. The name itself is
            // taken along.
            Item::Suffix => found.add(text.strip_prefix(b".").unwrap_or(text), true),
            Item::Unusable => found.skipped += 1,
            _ => {}
        }
        self.value_ended();
        Ok(())
    }

    fn word(&mut self) -> Result<()> {
        let number = || {
            let digits = self.text.iter().all(|byte| matches!(byte, b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E'));
            digits && std::str::from_utf8(&self.text).is_ok_and(|text| text.parse::<f64>().is_ok())
        };
        if !matches!(self.text.as_slice(), b"true" | b"false" | b"null") && !number() {
            return Err(INVALID.to_string());
        }
        if let Some(Level { what: What::Rule(rule), key: Item::Invert, .. }) = self.levels.last_mut() {
            rule.invert = self.text == b"true";
        }
        self.value_ended();
        Ok(())
    }
}
