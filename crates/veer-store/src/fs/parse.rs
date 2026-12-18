//! The SQL the stores use, read into a tree: statements on one table, with
//! the expressions, functions and clauses the `db_*` modules write. Names
//! are resolved against the tables while reading, so a statement that runs
//! only compares positions.

use std::sync::Arc;

use anyhow::Result;

use super::table::{Catalog, TableDef};
use super::value::{Affinity, Cell};
use crate::sql::SqliteError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Is,
    IsNot,
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Concat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Func {
    Lower,
    Upper,
    Trim,
    Length,
    Instr,
    Coalesce,
    /// `strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`, the one form in use.
    Now,
}

#[derive(Debug, Clone)]
pub enum Expr {
    Lit(Cell),
    Param(usize),
    /// A column of the row at hand.
    Col(usize),
    /// The row's number, also under the name of an INTEGER PRIMARY KEY.
    RowId,
    /// `excluded.<column>` of an upsert.
    Excluded(usize),
    Not(Box<Expr>),
    Neg(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>, Affinity),
    In { value: Box<Expr>, list: Vec<Expr>, not: bool, affinity: Affinity },
    /// `CASE WHEN .. THEN .. ELSE .. END`.
    Case(Vec<(Expr, Expr)>, Option<Box<Expr>>),
    Call(Func, Vec<Expr>),
    Cast(Box<Expr>, Cast),
    /// `COUNT(*)`.
    Count,
    Sum(Box<Expr>),
    /// `(SELECT ..)`: the first column of the first row.
    Scalar(Box<Select>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cast {
    Blob,
    Text,
    Integer,
}

#[derive(Debug, Clone)]
pub struct Order {
    pub by: Expr,
    pub desc: bool,
}

#[derive(Debug, Clone)]
pub struct Select {
    pub from: From,
    pub columns: Vec<Expr>,
    pub names: Vec<String>,
    pub filter: Option<Expr>,
    pub group: Vec<Expr>,
    pub having: Option<Expr>,
    pub order: Vec<Order>,
    pub limit: Option<Expr>,
    pub offset: Option<Expr>,
    pub aggregate: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum From {
    /// No FROM: one empty row.
    Nothing,
    Table(usize),
    /// `sqlite_master`: one row per table and named index.
    Master,
}

#[derive(Debug, Clone)]
pub enum OnConflict {
    Fail,
    Replace,
    /// `ON CONFLICT(..) DO UPDATE SET ..`, with the position of the unique
    /// key it names.
    Update { key: usize, set: Vec<(usize, Expr)> },
}

#[derive(Debug, Clone)]
pub enum Stmt {
    Select(Select),
    Insert { table: usize, columns: Vec<Target>, rows: Vec<Vec<Expr>>, conflict: OnConflict },
    Update { table: usize, set: Vec<(usize, Expr)>, filter: Option<Expr> },
    Delete { table: usize, filter: Option<Expr> },
    Pragma { name: String, value: String },
    /// `VACUUM INTO`: a copy of the database in a new file.
    VacuumInto(Expr),
}

/// What a value of an INSERT goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    RowId,
    Column(usize),
}

pub struct Parsed {
    pub stmt: Stmt,
    pub params: usize,
}

fn error(message: String) -> anyhow::Error {
    SqliteError::new(1, &message).into()
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    /// `"name"`.
    Quoted(String),
    Text(String),
    Number(Cell),
    Param,
    Sign(&'static str),
    End,
}

const SIGNS: &[&str] = &["<>", "!=", "<=", ">=", "==", "||", "(", ")", ",", ".", ";", "=", "<", ">", "+", "-", "*", "/", "%"];

/// The tokens of a statement, and where in it each one is.
fn tokens(sql: &str) -> Result<(Vec<Token>, Vec<(usize, usize)>)> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    let mut spans = Vec::new();
    let mut i = 0;
    let quoted = |from: usize, mark: u8| -> Result<(String, usize)> {
        let mut text = Vec::new();
        let mut i = from;
        loop {
            match b.get(i) {
                None => return Err(error(format!("unrecognized token: \"{}\"", &sql[from - 1..]))),
                Some(c) if *c == mark && b.get(i + 1) == Some(&mark) => {
                    text.push(mark);
                    i += 2;
                }
                Some(c) if *c == mark => return Ok((String::from_utf8_lossy(&text).into_owned(), i + 1)),
                Some(c) => {
                    text.push(*c);
                    i += 1;
                }
            }
        }
    };
    while let Some(&c) = b.get(i) {
        let start = i;
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'\'' || c == b'"' {
            let (text, next) = quoted(i + 1, c)?;
            out.push(if c == b'"' { Token::Quoted(text) } else { Token::Text(text) });
            i = next;
        } else if c == b'?' {
            out.push(Token::Param);
            i += 1;
        } else if c.is_ascii_digit() || (c == b'.' && b.get(i + 1).is_some_and(u8::is_ascii_digit)) {
            let from = i;
            while b.get(i).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'.') {
                i += 1;
            }
            let number = Cell::text(&sql[from..i]).with_affinity(Affinity::Integer);
            if !matches!(number, Cell::Int(_) | Cell::Real(_)) {
                return Err(error(format!("unrecognized token: \"{}\"", &sql[from..i])));
            }
            out.push(Token::Number(number));
        } else if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            let from = i;
            while b.get(i).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c >= 0x80) {
                i += 1;
            }
            out.push(Token::Word(sql[from..i].to_string()));
        } else if let Some(sign) = SIGNS.iter().find(|sign| b[i..].starts_with(sign.as_bytes())) {
            out.push(Token::Sign(sign));
            i += sign.len();
        } else {
            return Err(error(format!("unrecognized token: \"{}\"", sql[i..].chars().next().unwrap_or('?'))));
        }
        spans.push((start, i));
    }
    out.push(Token::End);
    spans.push((sql.len(), sql.len()));
    Ok((out, spans))
}

/// What names mean at the point being read.
#[derive(Clone)]
enum Scope {
    Nothing,
    Table(Arc<TableDef>),
    /// `SET` of an upsert: the table's own row, and `excluded`.
    Upsert(Arc<TableDef>),
    Master,
}

/// The columns of `sqlite_master`.
pub const MASTER_COLUMNS: [&str; 3] = ["type", "name", "tbl_name"];

struct Parser<'a> {
    catalog: &'a Catalog,
    sql: &'a str,
    tokens: Vec<Token>,
    spans: Vec<(usize, usize)>,
    at: usize,
    params: usize,
    scope: Scope,
    aggregate: bool,
}

/// Reads one statement.
pub fn parse(sql: &str, catalog: &Catalog) -> Result<Parsed> {
    let (tokens, spans) = tokens(sql)?;
    let mut p = Parser { catalog, sql, tokens, spans, at: 0, params: 0, scope: Scope::Nothing, aggregate: false };
    let stmt = p.statement()?;
    p.sign(";");
    if *p.peek() != Token::End {
        return Err(p.unexpected());
    }
    Ok(Parsed { stmt, params: p.params })
}

/// Reads expressions on a table's row, separated by commas (the keys and
/// conditions of the schema's indexes).
pub fn parse_row_list(sql: &str, def: &Arc<TableDef>) -> Result<Vec<Expr>> {
    let catalog = Catalog::default();
    let (tokens, spans) = tokens(sql)?;
    let mut p = Parser { catalog: &catalog, sql, tokens, spans, at: 0, params: 0, scope: Scope::Table(def.clone()), aggregate: false };
    let list = p.list()?;
    if *p.peek() != Token::End {
        return Err(p.unexpected());
    }
    Ok(list)
}

impl Parser<'_> {
    fn peek(&self) -> &Token {
        &self.tokens[self.at]
    }

    fn next(&mut self) -> Token {
        let token = self.tokens[self.at].clone();
        if self.at + 1 < self.tokens.len() {
            self.at += 1;
        }
        token
    }

    fn unexpected(&self) -> anyhow::Error {
        error(match self.peek() {
            Token::End => "incomplete input".to_string(),
            Token::Word(s) | Token::Quoted(s) | Token::Text(s) => format!("near \"{s}\": syntax error"),
            Token::Number(n) => format!("near \"{}\": syntax error", String::from_utf8_lossy(&n.to_text())),
            Token::Param => "near \"?\": syntax error".to_string(),
            Token::Sign(s) => format!("near \"{s}\": syntax error"),
        })
    }

    fn is_word(&self, at: usize, word: &str) -> bool {
        matches!(self.tokens.get(at), Some(Token::Word(w)) if w.eq_ignore_ascii_case(word))
    }

    /// Takes the words if they come next.
    fn words(&mut self, words: &str) -> bool {
        let words: Vec<&str> = words.split(' ').collect();
        if words.iter().enumerate().all(|(i, word)| self.is_word(self.at + i, word)) {
            self.at += words.len();
            return true;
        }
        false
    }

    fn expect_words(&mut self, words: &str) -> Result<()> {
        if self.words(words) {
            return Ok(());
        }
        Err(self.unexpected())
    }

    fn sign(&mut self, sign: &str) -> bool {
        if matches!(self.peek(), Token::Sign(s) if *s == sign) {
            self.at += 1;
            return true;
        }
        false
    }

    fn expect(&mut self, sign: &str) -> Result<()> {
        if self.sign(sign) {
            return Ok(());
        }
        Err(self.unexpected())
    }

    fn name(&mut self) -> Result<String> {
        match self.peek().clone() {
            Token::Word(name) | Token::Quoted(name) => {
                self.next();
                Ok(name)
            }
            _ => Err(self.unexpected()),
        }
    }

    fn table(&mut self) -> Result<(usize, Arc<TableDef>)> {
        let name = self.name()?;
        self.catalog.find(&name).ok_or_else(|| error(format!("no such table: {name}")))
    }

    fn statement(&mut self) -> Result<Stmt> {
        if self.words("SELECT") {
            return Ok(Stmt::Select(self.select()?));
        }
        if self.words("INSERT OR REPLACE INTO") {
            return self.insert(OnConflict::Replace);
        }
        if self.words("INSERT INTO") {
            return self.insert(OnConflict::Fail);
        }
        if self.words("UPDATE") {
            let (table, def) = self.table()?;
            self.scope = Scope::Table(def.clone());
            self.expect_words("SET")?;
            let set = self.assignments(&def)?;
            let filter = self.filter()?;
            return Ok(Stmt::Update { table, set, filter });
        }
        if self.words("DELETE FROM") {
            let (table, def) = self.table()?;
            self.scope = Scope::Table(def);
            let filter = self.filter()?;
            return Ok(Stmt::Delete { table, filter });
        }
        if self.words("PRAGMA") {
            return self.pragma();
        }
        if self.words("VACUUM INTO") {
            return Ok(Stmt::VacuumInto(self.expr()?));
        }
        Err(self.unexpected())
    }

    fn pragma(&mut self) -> Result<Stmt> {
        let name = self.name()?.to_ascii_lowercase();
        let close = self.sign("(");
        let mut value = String::new();
        if close || self.sign("=") {
            value = match self.next() {
                Token::Word(s) | Token::Quoted(s) | Token::Text(s) => s,
                Token::Number(n) => String::from_utf8_lossy(&n.to_text()).into_owned(),
                _ => return Err(self.unexpected()),
            };
        }
        if close {
            self.expect(")")?;
        }
        Ok(Stmt::Pragma { name, value })
    }

    fn filter(&mut self) -> Result<Option<Expr>> {
        if self.words("WHERE") {
            return Ok(Some(self.expr()?));
        }
        Ok(None)
    }

    fn list(&mut self) -> Result<Vec<Expr>> {
        let mut out = vec![self.expr()?];
        while self.sign(",") {
            out.push(self.expr()?);
        }
        Ok(out)
    }

    fn assignments(&mut self, def: &TableDef) -> Result<Vec<(usize, Expr)>> {
        let mut out = Vec::new();
        loop {
            let name = self.name()?;
            let column = def.column(&name).ok_or_else(|| error(format!("no such column: {name}")))?;
            if def.row_id == Some(column) {
                return Err(error(format!("cannot change {}.{name}", def.name)));
            }
            self.expect("=")?;
            out.push((column, self.expr()?));
            if !self.sign(",") {
                return Ok(out);
            }
        }
    }

    fn insert(&mut self, mut conflict: OnConflict) -> Result<Stmt> {
        let (table, def) = self.table()?;
        let target = |column: usize| if def.row_id == Some(column) { Target::RowId } else { Target::Column(column) };
        let mut columns = Vec::new();
        if self.sign("(") {
            loop {
                let name = self.name()?;
                let column = def.column(&name).ok_or_else(|| error(format!("table {} has no column named {name}", def.name)))?;
                columns.push(target(column));
                if !self.sign(",") {
                    break;
                }
            }
            self.expect(")")?;
        } else {
            columns = (0..def.declared).map(target).collect();
        }
        self.expect_words("VALUES")?;
        let mut rows = Vec::new();
        loop {
            self.expect("(")?;
            let row = self.list()?;
            self.expect(")")?;
            if row.len() != columns.len() {
                return Err(error(format!("{} values for {} columns", row.len(), columns.len())));
            }
            rows.push(row);
            if !self.sign(",") {
                break;
            }
        }
        if self.words("ON CONFLICT") {
            self.expect("(")?;
            let mut names = vec![self.name()?];
            while self.sign(",") {
                names.push(self.name()?);
            }
            self.expect(")")?;
            self.expect_words("DO UPDATE SET")?;
            let key = def
                .key_on(&names)
                .ok_or_else(|| error("ON CONFLICT clause does not match any PRIMARY KEY or UNIQUE constraint".to_string()))?;
            self.scope = Scope::Upsert(def.clone());
            let set = self.assignments(&def)?;
            conflict = OnConflict::Update { key, set };
        }
        Ok(Stmt::Insert { table, columns, rows, conflict })
    }

    fn select(&mut self) -> Result<Select> {
        // The columns come before the table that says what they are.
        let outer = std::mem::replace(&mut self.scope, Scope::Nothing);
        let outer_aggregate = std::mem::replace(&mut self.aggregate, false);
        let columns_at = self.at;
        let mut from = From::Nothing;
        if let Some(at) = self.from_position() {
            self.at = at + 1;
            if self.is_word(self.at, "sqlite_master") {
                self.next();
                from = From::Master;
                self.scope = Scope::Master;
            } else {
                let (table, def) = self.table()?;
                from = From::Table(table);
                self.scope = Scope::Table(def);
            }
        }
        let after_table = self.at;
        self.at = columns_at;

        let mut columns = Vec::new();
        let mut names = Vec::new();
        loop {
            let start = self.at;
            columns.push(self.expr()?);
            names.push(self.source(start, self.at));
            if !self.sign(",") {
                break;
            }
        }
        if from != From::Nothing {
            self.expect_words("FROM")?;
            self.at = after_table;
        }
        let filter = self.filter()?;
        let mut group = Vec::new();
        let mut having = None;
        if self.words("GROUP BY") {
            group = self.list()?;
            if self.words("HAVING") {
                having = Some(self.expr()?);
            }
        }
        let mut order = Vec::new();
        if self.words("ORDER BY") {
            loop {
                let by = self.expr()?;
                let desc = self.words("DESC");
                if !desc {
                    self.words("ASC");
                }
                order.push(Order { by, desc });
                if !self.sign(",") {
                    break;
                }
            }
        }
        let mut limit = None;
        let mut offset = None;
        if self.words("LIMIT") {
            limit = Some(self.expr()?);
            if self.words("OFFSET") {
                offset = Some(self.expr()?);
            }
        }
        let aggregate = std::mem::replace(&mut self.aggregate, outer_aggregate) || !group.is_empty();
        self.scope = outer;
        Ok(Select { from, columns, names, filter, group, having, order, limit, offset, aggregate })
    }

    /// The FROM of the SELECT being read.
    fn from_position(&self) -> Option<usize> {
        let mut depth = 0;
        for at in self.at..self.tokens.len() {
            match &self.tokens[at] {
                Token::Sign("(") => depth += 1,
                Token::Sign(")") if depth == 0 => return None,
                Token::Sign(")") => depth -= 1,
                _ if depth == 0 && self.is_word(at, "FROM") => return Some(at),
                _ => {}
            }
        }
        None
    }

    /// A result column's name: the column's own, else its text.
    fn source(&self, from: usize, to: usize) -> String {
        match &self.tokens[from] {
            Token::Quoted(name) if to == from + 1 => name.clone(),
            _ => self.sql[self.spans[from].0..self.spans[to - 1].1].to_string(),
        }
    }

    fn expr(&mut self) -> Result<Expr> {
        let mut left = self.and()?;
        while self.words("OR") {
            left = Expr::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Expr> {
        let mut left = self.not()?;
        while self.words("AND") {
            left = Expr::And(Box::new(left), Box::new(self.not()?));
        }
        Ok(left)
    }

    fn not(&mut self) -> Result<Expr> {
        if self.words("NOT") {
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        self.equality()
    }

    fn equality(&mut self) -> Result<Expr> {
        let mut left = self.relation()?;
        loop {
            let op = if self.sign("=") || self.sign("==") {
                Op::Eq
            } else if self.sign("<>") || self.sign("!=") {
                Op::Ne
            } else if self.words("IS NOT") {
                Op::IsNot
            } else if self.words("IS") {
                Op::Is
            } else if self.is_word(self.at, "IN") || (self.is_word(self.at, "NOT") && self.is_word(self.at + 1, "IN")) {
                let not = self.words("NOT");
                self.expect_words("IN")?;
                self.expect("(")?;
                let list = if self.sign(")") {
                    Vec::new()
                } else {
                    let list = self.list()?;
                    self.expect(")")?;
                    list
                };
                let affinity = self.affinity(&left);
                left = Expr::In { value: Box::new(left), list, not, affinity };
                continue;
            } else {
                return Ok(left);
            };
            let right = self.relation()?;
            left = self.compare(op, left, right);
        }
    }

    fn relation(&mut self) -> Result<Expr> {
        let mut left = self.sum()?;
        loop {
            let op = if self.sign("<=") {
                Op::Le
            } else if self.sign("<") {
                Op::Lt
            } else if self.sign(">=") {
                Op::Ge
            } else if self.sign(">") {
                Op::Gt
            } else {
                return Ok(left);
            };
            let right = self.sum()?;
            left = self.compare(op, left, right);
        }
    }

    fn compare(&self, op: Op, left: Expr, right: Expr) -> Expr {
        let affinity = match (self.affinity(&left), self.affinity(&right)) {
            (Affinity::Integer, _) | (_, Affinity::Integer) => Affinity::Integer,
            (Affinity::Text, _) | (_, Affinity::Text) => Affinity::Text,
            _ => Affinity::None,
        };
        Expr::Bin(op, Box::new(left), Box::new(right), affinity)
    }

    fn affinity(&self, expr: &Expr) -> Affinity {
        match (expr, &self.scope) {
            (Expr::RowId, _) | (Expr::Cast(_, Cast::Integer), _) => Affinity::Integer,
            (Expr::Cast(_, Cast::Text), _) | (Expr::Col(_), Scope::Master) => Affinity::Text,
            (Expr::Col(i) | Expr::Excluded(i), Scope::Table(def) | Scope::Upsert(def)) => def.columns[*i].affinity,
            _ => Affinity::None,
        }
    }

    fn sum(&mut self) -> Result<Expr> {
        let mut left = self.product()?;
        loop {
            let op = if self.sign("+") {
                Op::Add
            } else if self.sign("-") {
                Op::Sub
            } else {
                return Ok(left);
            };
            left = Expr::Bin(op, Box::new(left), Box::new(self.product()?), Affinity::None);
        }
    }

    fn product(&mut self) -> Result<Expr> {
        let mut left = self.concat()?;
        loop {
            let op = if self.sign("*") {
                Op::Mul
            } else if self.sign("/") {
                Op::Div
            } else if self.sign("%") {
                Op::Rem
            } else {
                return Ok(left);
            };
            left = Expr::Bin(op, Box::new(left), Box::new(self.concat()?), Affinity::None);
        }
    }

    fn concat(&mut self) -> Result<Expr> {
        let mut left = self.unary()?;
        while self.sign("||") {
            left = Expr::Bin(Op::Concat, Box::new(left), Box::new(self.unary()?), Affinity::None);
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Expr> {
        if self.sign("-") {
            return Ok(match self.unary()? {
                Expr::Lit(Cell::Int(v)) => Expr::Lit(Cell::Int(v.wrapping_neg())),
                other => Expr::Neg(Box::new(other)),
            });
        }
        self.atom()
    }

    fn atom(&mut self) -> Result<Expr> {
        let token = self.peek().clone();
        match token {
            Token::Number(n) => {
                self.next();
                Ok(Expr::Lit(n))
            }
            Token::Text(s) => {
                self.next();
                Ok(Expr::Lit(Cell::text(&s)))
            }
            Token::Param => {
                self.next();
                self.params += 1;
                Ok(Expr::Param(self.params - 1))
            }
            Token::Sign("(") => {
                self.next();
                let inner = if self.words("SELECT") { Expr::Scalar(Box::new(self.select()?)) } else { self.expr()? };
                self.expect(")")?;
                Ok(inner)
            }
            Token::Word(_) if self.words("NULL") => Ok(Expr::Lit(Cell::Null)),
            Token::Word(_) if self.words("CASE") => self.case(),
            Token::Word(_) if self.words("CAST") => self.cast(),
            Token::Word(name) | Token::Quoted(name) => {
                self.next();
                if self.sign("(") {
                    return self.call(&name);
                }
                if self.sign(".") {
                    let column = self.name()?;
                    return self.column(Some(&name), &column);
                }
                self.column(None, &name)
            }
            _ => Err(self.unexpected()),
        }
    }

    fn case(&mut self) -> Result<Expr> {
        let mut arms = Vec::new();
        while self.words("WHEN") {
            let when = self.expr()?;
            self.expect_words("THEN")?;
            arms.push((when, self.expr()?));
        }
        let other = if self.words("ELSE") { Some(Box::new(self.expr()?)) } else { None };
        self.expect_words("END")?;
        if arms.is_empty() {
            return Err(self.unexpected());
        }
        Ok(Expr::Case(arms, other))
    }

    fn cast(&mut self) -> Result<Expr> {
        self.expect("(")?;
        let value = self.expr()?;
        self.expect_words("AS")?;
        let cast = if self.words("BLOB") {
            Cast::Blob
        } else if self.words("TEXT") {
            Cast::Text
        } else if self.words("INTEGER") {
            Cast::Integer
        } else {
            return Err(self.unexpected());
        };
        self.expect(")")?;
        Ok(Expr::Cast(Box::new(value), cast))
    }

    /// A call; its `(` is read.
    fn call(&mut self, name: &str) -> Result<Expr> {
        let lower = name.to_ascii_lowercase();
        if lower == "count" {
            self.expect("*")?;
            self.expect(")")?;
            self.aggregate = true;
            return Ok(Expr::Count);
        }
        let mut args = self.list()?;
        self.expect(")")?;
        let (func, count) = match lower.as_str() {
            "sum" if args.len() == 1 => {
                self.aggregate = true;
                return Ok(Expr::Sum(Box::new(args.remove(0))));
            }
            "strftime" => {
                let now = args.len() == 2 && matches!((&args[0], &args[1]), (Expr::Lit(a), Expr::Lit(b)) if *a == Cell::text("%Y-%m-%dT%H:%M:%fZ") && *b == Cell::text("now"));
                if !now {
                    return Err(error("only the time now can be formatted".to_string()));
                }
                args.clear();
                (Func::Now, 0)
            }
            "lower" => (Func::Lower, 1),
            "upper" => (Func::Upper, 1),
            "trim" => (Func::Trim, 1),
            "length" => (Func::Length, 1),
            "instr" => (Func::Instr, 2),
            "coalesce" | "ifnull" => (Func::Coalesce, args.len().max(2)),
            _ => return Err(error(format!("no such function: {name}"))),
        };
        if args.len() != count {
            return Err(error(format!("wrong number of arguments to function {name}()")));
        }
        Ok(Expr::Call(func, args))
    }

    fn column(&self, table: Option<&str>, name: &str) -> Result<Expr> {
        let missing = || error(format!("no such column: {}{name}", table.map(|t| format!("{t}.")).unwrap_or_default()));
        let (def, excluded) = match (&self.scope, table) {
            (Scope::Master, None) => {
                return MASTER_COLUMNS.iter().position(|column| column.eq_ignore_ascii_case(name)).map(Expr::Col).ok_or_else(missing);
            }
            (Scope::Upsert(def), Some(table)) if table.eq_ignore_ascii_case("excluded") => (def, true),
            (Scope::Table(def) | Scope::Upsert(def), table) if table.is_none_or(|table| table.eq_ignore_ascii_case(&def.name)) => (def, false),
            _ => return Err(missing()),
        };
        match def.column(name) {
            Some(column) if excluded => Ok(Expr::Excluded(column)),
            Some(column) if def.row_id == Some(column) => Ok(Expr::RowId),
            Some(column) => Ok(Expr::Col(column)),
            None if !excluded && name.eq_ignore_ascii_case("rowid") => Ok(Expr::RowId),
            None => Err(missing()),
        }
    }
}
