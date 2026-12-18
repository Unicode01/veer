//! Values: what a cell of a table holds, and how SQLite compares and
//! converts them.

use std::cmp::Ordering;
use std::sync::Arc;

use crate::sql::{ToSqlOutput, ValueRef};

/// One value of a table or an expression. Text is bytes: SQLite takes any.
#[derive(Debug, Clone)]
pub enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(Arc<[u8]>),
    Blob(Arc<[u8]>),
}

/// What a column's declared type makes of a value (SQLite's affinity).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Affinity {
    Integer,
    Text,
    None,
}

fn bytes(b: &[u8]) -> Arc<[u8]> {
    // The empty text is everywhere, and the default shares one allocation.
    if b.is_empty() {
        Arc::default()
    } else {
        Arc::from(b)
    }
}

impl Cell {
    pub fn text(s: &str) -> Cell {
        Cell::Text(bytes(s.as_bytes()))
    }

    pub fn text_bytes(b: &[u8]) -> Cell {
        Cell::Text(bytes(b))
    }

    pub fn blob(b: &[u8]) -> Cell {
        Cell::Blob(bytes(b))
    }

    pub fn from_param(value: &ToSqlOutput<'_>) -> Cell {
        match value {
            ToSqlOutput::Borrowed(v) => Cell::from_ref(*v),
            ToSqlOutput::Owned(v) => Cell::from_ref(ValueRef::from(v)),
            // rusqlite's type has kinds this crate never turns on.
            #[allow(unreachable_patterns)]
            _ => Cell::Null,
        }
    }

    pub fn from_ref(value: ValueRef<'_>) -> Cell {
        match value {
            ValueRef::Null => Cell::Null,
            ValueRef::Integer(v) => Cell::Int(v),
            ValueRef::Real(v) => Cell::Real(v),
            ValueRef::Text(b) => Cell::text_bytes(b),
            ValueRef::Blob(b) => Cell::blob(b),
        }
    }

    pub fn as_ref(&self) -> ValueRef<'_> {
        match self {
            Cell::Null => ValueRef::Null,
            Cell::Int(v) => ValueRef::Integer(*v),
            Cell::Real(v) => ValueRef::Real(*v),
            Cell::Text(b) => ValueRef::Text(b),
            Cell::Blob(b) => ValueRef::Blob(b),
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, Cell::Null)
    }

    /// `sqlite3_value_text`: how a number reads as text.
    pub fn to_text(&self) -> Arc<[u8]> {
        match self {
            Cell::Null => Arc::default(),
            Cell::Int(v) => bytes(v.to_string().as_bytes()),
            Cell::Real(v) => bytes(real_text(*v).as_bytes()),
            Cell::Text(b) | Cell::Blob(b) => b.clone(),
        }
    }

    /// The number arithmetic takes a value for: text counts up to where it
    /// stops being a number.
    pub fn to_number(&self) -> Cell {
        match self {
            Cell::Null | Cell::Int(_) | Cell::Real(_) => self.clone(),
            Cell::Text(b) | Cell::Blob(b) => number_prefix(b),
        }
    }

    /// The truth of a condition: NULL is neither.
    pub fn truth(&self) -> Option<bool> {
        match self.to_number() {
            Cell::Null => None,
            Cell::Int(v) => Some(v != 0),
            Cell::Real(v) => Some(v != 0.0),
            Cell::Text(_) | Cell::Blob(_) => Some(false),
        }
    }

    pub fn with_affinity(self, affinity: Affinity) -> Cell {
        match (affinity, &self) {
            (Affinity::Integer, Cell::Text(b)) => whole_number(b).unwrap_or(self),
            (Affinity::Integer, Cell::Real(v)) => real_as_int(*v).map_or(self, Cell::Int),
            (Affinity::Text, Cell::Int(_) | Cell::Real(_)) => Cell::Text(self.to_text()),
            _ => self,
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Cell::Null => 0,
            Cell::Int(_) | Cell::Real(_) => 1,
            Cell::Text(_) => 2,
            Cell::Blob(_) => 3,
        }
    }
}

/// SQLite's order: NULL, numbers, text, blobs. Two NULLs are equal here, as
/// in GROUP BY and ORDER BY; what they mean to `=` and to a unique index is
/// decided where those are evaluated.
impl Ord for Cell {
    fn cmp(&self, other: &Cell) -> Ordering {
        match (self, other) {
            (Cell::Int(a), Cell::Int(b)) => a.cmp(b),
            (Cell::Int(a), Cell::Real(b)) => int_real(*a, *b),
            (Cell::Real(a), Cell::Int(b)) => int_real(*b, *a).reverse(),
            (Cell::Real(a), Cell::Real(b)) => a.partial_cmp(b).unwrap_or_else(|| a.total_cmp(b)),
            (Cell::Text(a), Cell::Text(b)) | (Cell::Blob(a), Cell::Blob(b)) => a.cmp(b),
            _ => self.rank().cmp(&other.rank()),
        }
    }
}

impl PartialOrd for Cell {
    fn partial_cmp(&self, other: &Cell) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Cell {
    fn eq(&self, other: &Cell) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Cell {}

fn int_real(a: i64, b: f64) -> Ordering {
    if b >= 9_223_372_036_854_775_808.0 {
        return Ordering::Less;
    }
    if b < -9_223_372_036_854_775_808.0 {
        return Ordering::Greater;
    }
    let whole = b.trunc();
    a.cmp(&(whole as i64)).then_with(|| 0.0f64.total_cmp(&(b - whole + 0.0)))
}

fn real_as_int(v: f64) -> Option<i64> {
    (v.trunc() == v && (-9_223_372_036_854_775_808.0..9_223_372_036_854_775_808.0).contains(&v)).then_some(v as i64)
}

/// `%!.15g`: at least one digit behind the point.
fn real_text(v: f64) -> String {
    let s = crate::goshim::format_float_g(v);
    if s.bytes().all(|c| c.is_ascii_digit() || c == b'-') {
        s + ".0"
    } else {
        s
    }
}

/// The length of the number `b` starts with, and whether it is a whole one.
fn number_len(b: &[u8]) -> (usize, bool) {
    let digits = |mut i: usize| {
        let from = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        (i, i - from)
    };
    let sign = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    let (mut end, whole) = digits(sign);
    let mut fraction = 0;
    let mut int = true;
    if b.get(end) == Some(&b'.') {
        let (to, n) = digits(end + 1);
        if whole + n > 0 {
            end = to;
            fraction = n;
            int = false;
        }
    }
    if whole + fraction == 0 {
        return (0, true);
    }
    if matches!(b.get(end), Some(b'e' | b'E')) {
        let sign = usize::from(matches!(b.get(end + 1), Some(b'+' | b'-')));
        let (to, n) = digits(end + 1 + sign);
        if n > 0 {
            end = to;
            int = false;
        }
    }
    (end, int)
}

fn parse_number(b: &[u8], int: bool) -> Cell {
    let s = std::str::from_utf8(b).unwrap_or("0");
    if int {
        if let Ok(v) = s.trim_start_matches('+').parse::<i64>() {
            return Cell::Int(v);
        }
    }
    Cell::Real(s.parse().unwrap_or(0.0))
}

fn number_prefix(b: &[u8]) -> Cell {
    let b = b.trim_ascii_start();
    let (len, int) = number_len(b);
    if len == 0 {
        return Cell::Int(0);
    }
    parse_number(&b[..len], int)
}

/// The number the whole text is, for a column of INTEGER affinity.
fn whole_number(b: &[u8]) -> Option<Cell> {
    let b = b.trim_ascii();
    let (len, int) = number_len(b);
    if len == 0 || len != b.len() {
        return None;
    }
    Some(match parse_number(b, int) {
        Cell::Real(v) => real_as_int(v).map_or(Cell::Real(v), Cell::Int),
        cell => cell,
    })
}
