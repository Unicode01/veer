//! Runs the statements `parse.rs` reads.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;

use super::parse::{Cast, Expr, From, Func, Op, OnConflict, Select, Stmt, Target};
use super::table::{cell, Catalog, Row, Table, TableDef};
use super::value::{Affinity, Cell};
use crate::sql::{ExecResult, SqliteError};

/// `SQLITE_CONSTRAINT_PRIMARYKEY`, `SQLITE_CONSTRAINT_NOTNULL`.
const CONSTRAINT_PRIMARY_KEY: i32 = 1555;
const CONSTRAINT_NOT_NULL: i32 = 1299;
/// `SQLITE_MISMATCH`, `SQLITE_FULL`.
const MISMATCH: i32 = 20;
const FULL: i32 = 13;

pub type Tables = [Arc<Table>];

/// What an expression can refer to.
#[derive(Clone, Copy)]
pub struct Env<'a> {
    run: Option<&'a Run<'a>>,
    def: Option<&'a TableDef>,
    id: i64,
    row: &'a [Cell],
    excluded: &'a [Cell],
    group: Option<&'a [(i64, Row)]>,
}

/// One run of a statement: its parameters, and what it reads from.
pub struct Run<'a> {
    pub catalog: &'a Catalog,
    pub tables: &'a Tables,
    pub params: &'a [Cell],
    now: &'a OnceCell<Cell>,
}

impl<'a> Run<'a> {
    /// `now` is one time for the whole statement, as in SQLite.
    pub fn new(catalog: &'a Catalog, tables: &'a Tables, params: &'a [Cell], now: &'a OnceCell<Cell>) -> Run<'a> {
        Run { catalog, tables, params, now }
    }

    pub fn env(&'a self) -> Env<'a> {
        Env { run: Some(self), def: None, id: 0, row: &[], excluded: &[], group: None }
    }

    fn now(&self) -> Cell {
        self.now
            .get_or_init(|| {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
                Cell::text(&utc_text(now.as_millis() as i64))
            })
            .clone()
    }
}

impl<'a> Env<'a> {
    /// Just a row, for the keys and conditions of the schema.
    pub fn row(def: &'a TableDef, id: i64, row: &'a [Cell]) -> Env<'a> {
        Env { run: None, def: Some(def), id, row, excluded: &[], group: None }
    }

    fn on(&self, def: &'a TableDef, id: i64, row: &'a [Cell]) -> Env<'a> {
        Env { def: Some(def), id, row, ..*self }
    }
}

/// `2026-12-18T23:12:19.123Z`.
fn utc_text(unix_ms: i64) -> String {
    let (days, ms) = (unix_ms.div_euclid(86_400_000), unix_ms.rem_euclid(86_400_000));
    // Days to a date (H. Hinnant's civil_from_days).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (h, m, s) = (ms / 3_600_000, ms / 60_000 % 60, ms / 1000 % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}.{:03}Z", ms % 1000)
}

fn truth(value: Option<bool>) -> Cell {
    match value {
        Some(value) => Cell::Int(i64::from(value)),
        None => Cell::Null,
    }
}

fn compare(op: Op, a: Cell, b: Cell, affinity: Affinity) -> Option<bool> {
    let (a, b) = (a.with_affinity(affinity), b.with_affinity(affinity));
    match op {
        Op::Is => return Some(a == b),
        Op::IsNot => return Some(a != b),
        _ if a.is_null() || b.is_null() => return None,
        _ => {}
    }
    let order = a.cmp(&b);
    Some(match op {
        Op::Eq => order.is_eq(),
        Op::Ne => order.is_ne(),
        Op::Lt => order.is_lt(),
        Op::Le => order.is_le(),
        Op::Gt => order.is_gt(),
        _ => order.is_ge(),
    })
}

fn arithmetic(op: Op, a: &Cell, b: &Cell) -> Cell {
    let (a, b) = (a.to_number(), b.to_number());
    if let (Cell::Int(a), Cell::Int(b)) = (&a, &b) {
        let whole = match op {
            Op::Add => a.checked_add(*b),
            Op::Sub => a.checked_sub(*b),
            Op::Mul => a.checked_mul(*b),
            Op::Div if *b == 0 => return Cell::Null,
            Op::Div => a.checked_div(*b),
            _ if *b == 0 => return Cell::Null,
            _ => Some(a.wrapping_rem(*b)),
        };
        if let Some(whole) = whole {
            return Cell::Int(whole);
        }
    }
    let real = |cell: &Cell| match cell {
        Cell::Int(v) => Some(*v as f64),
        Cell::Real(v) => Some(*v),
        _ => None,
    };
    let (Some(a), Some(b)) = (real(&a), real(&b)) else { return Cell::Null };
    match op {
        Op::Add => Cell::Real(a + b),
        Op::Sub => Cell::Real(a - b),
        Op::Mul => Cell::Real(a * b),
        Op::Div if b == 0.0 => Cell::Null,
        Op::Div => Cell::Real(a / b),
        _ if b as i64 == 0 => Cell::Null,
        _ => Cell::Real((a as i64).wrapping_rem(b as i64) as f64),
    }
}

pub fn eval(expr: &Expr, env: &Env<'_>) -> Result<Cell> {
    let outside = || anyhow::Error::from(SqliteError::new(1, "expression outside its statement"));
    Ok(match expr {
        Expr::Lit(value) => value.clone(),
        Expr::Param(i) => env.run.and_then(|run| run.params.get(*i)).cloned().unwrap_or(Cell::Null),
        Expr::Col(i) => match env.def {
            Some(def) => cell(def, env.row, *i),
            None => env.row.get(*i).cloned().unwrap_or(Cell::Null),
        },
        Expr::Excluded(i) => env.excluded.get(*i).cloned().unwrap_or(Cell::Null),
        Expr::RowId => Cell::Int(env.id),
        Expr::Not(inner) => truth(eval(inner, env)?.truth().map(|value| !value)),
        Expr::Neg(inner) => arithmetic(Op::Sub, &Cell::Int(0), &eval(inner, env)?),
        Expr::And(a, b) => match eval(a, env)?.truth() {
            Some(false) => Cell::Int(0),
            a => match (a, eval(b, env)?.truth()) {
                (_, Some(false)) => Cell::Int(0),
                (Some(true), Some(true)) => Cell::Int(1),
                _ => Cell::Null,
            },
        },
        Expr::Or(a, b) => match eval(a, env)?.truth() {
            Some(true) => Cell::Int(1),
            a => match (a, eval(b, env)?.truth()) {
                (_, Some(true)) => Cell::Int(1),
                (Some(false), Some(false)) => Cell::Int(0),
                _ => Cell::Null,
            },
        },
        Expr::Bin(Op::Concat, a, b, _) => {
            let (a, b) = (eval(a, env)?, eval(b, env)?);
            if a.is_null() || b.is_null() {
                Cell::Null
            } else {
                Cell::text_bytes(&[&a.to_text()[..], &b.to_text()[..]].concat())
            }
        }
        Expr::Bin(op @ (Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Rem), a, b, _) => arithmetic(*op, &eval(a, env)?, &eval(b, env)?),
        Expr::Bin(op, a, b, affinity) => truth(compare(*op, eval(a, env)?, eval(b, env)?, *affinity)),
        Expr::In { value, list, not, affinity } => {
            let value = eval(value, env)?;
            let mut found = Some(false);
            for item in list {
                match compare(Op::Eq, value.clone(), eval(item, env)?, *affinity) {
                    Some(true) => {
                        found = Some(true);
                        break;
                    }
                    Some(false) => {}
                    None => found = None,
                }
            }
            truth(found.map(|found| found != *not))
        }
        Expr::Case(arms, other) => {
            for (when, then) in arms {
                if eval(when, env)?.truth() == Some(true) {
                    return eval(then, env);
                }
            }
            match other {
                Some(other) => eval(other, env)?,
                None => Cell::Null,
            }
        }
        Expr::Cast(inner, cast) => match (eval(inner, env)?, cast) {
            (Cell::Null, _) => Cell::Null,
            (value, Cast::Blob) => Cell::Blob(value.to_text()),
            (value, Cast::Text) => Cell::Text(value.to_text()),
            (value, Cast::Integer) => match value.to_number() {
                Cell::Real(v) => Cell::Int(v as i64),
                value => value,
            },
        },
        Expr::Call(func, args) => call(*func, args, env)?,
        Expr::Count => Cell::Int(env.group.ok_or_else(outside)?.len() as i64),
        Expr::Sum(inner) => {
            let mut sum = Cell::Null;
            for (id, row) in env.group.ok_or_else(outside)? {
                let value = eval(inner, &Env { id: *id, row, group: None, ..*env })?;
                if value.is_null() {
                    continue;
                }
                sum = match (sum, value.to_number()) {
                    (Cell::Null, value) => value,
                    (Cell::Int(a), Cell::Int(b)) => Cell::Int(a.checked_add(b).ok_or_else(|| SqliteError::new(1, "integer overflow"))?),
                    (a, b) => arithmetic(Op::Add, &a, &b),
                };
            }
            sum
        }
        Expr::Scalar(select) => {
            let rows = run_select(select, env.run.ok_or_else(outside)?)?;
            rows.into_iter().next().and_then(|row| row.into_iter().next()).unwrap_or(Cell::Null)
        }
    })
}

fn call(func: Func, args: &[Expr], env: &Env<'_>) -> Result<Cell> {
    if func == Func::Coalesce {
        for arg in args {
            let value = eval(arg, env)?;
            if !value.is_null() {
                return Ok(value);
            }
        }
        return Ok(Cell::Null);
    }
    if func == Func::Now {
        return Ok(env.run.map_or(Cell::Null, Run::now));
    }
    let value = eval(&args[0], env)?;
    if value.is_null() {
        return Ok(Cell::Null);
    }
    Ok(match func {
        Func::Lower => Cell::text_bytes(&value.to_text().to_ascii_lowercase()),
        Func::Upper => Cell::text_bytes(&value.to_text().to_ascii_uppercase()),
        Func::Trim => {
            let text = value.to_text();
            let from = text.iter().position(|c| *c != b' ').unwrap_or(text.len());
            let to = text.iter().rposition(|c| *c != b' ').map_or(from, |to| to + 1);
            if to - from == text.len() {
                Cell::Text(text)
            } else {
                Cell::text_bytes(&text[from..to])
            }
        }
        Func::Length => Cell::Int(match &value {
            Cell::Blob(b) => b.len() as i64,
            // Characters up to a NUL.
            value => value.to_text().iter().take_while(|c| **c != 0).filter(|c| **c & 0xc0 != 0x80).count() as i64,
        }),
        _ => {
            let needle = eval(&args[1], env)?;
            if needle.is_null() {
                return Ok(Cell::Null);
            }
            let (text, needle) = (value.to_text(), needle.to_text());
            let at = if needle.is_empty() { Some(0) } else { text.windows(needle.len()).position(|part| part == &needle[..]) };
            Cell::Int(at.map_or(0, |at| text[..at].iter().filter(|c| **c & 0xc0 != 0x80).count() as i64 + 1))
        }
    })
}

/// Whether the value is the same for every row.
fn constant(expr: &Expr) -> bool {
    match expr {
        Expr::Lit(_) | Expr::Param(_) | Expr::Scalar(_) => true,
        Expr::Call(_, args) => args.iter().all(constant),
        _ => false,
    }
}

/// What a condition leaves of a table before it is looked at row by row.
enum Candidates {
    Ids(Vec<i64>),
    UpTo(i64),
}

fn candidates(table: &Table, filter: Option<&Expr>, env: &Env<'_>) -> Result<Candidates> {
    let mut parts = Vec::new();
    let mut open: Vec<&Expr> = filter.into_iter().collect();
    while let Some(expr) = open.pop() {
        match expr {
            Expr::And(a, b) => open.extend([&**a, &**b]),
            other => parts.push(other),
        }
    }
    let mut bound: BTreeMap<usize, &Expr> = BTreeMap::new();
    let mut up_to = i64::MAX;
    for part in parts {
        match part {
            Expr::Bin(op @ (Op::Eq | Op::Le | Op::Lt), a, b, _) if matches!(**a, Expr::RowId) && constant(b) => {
                let value = eval(b, env)?.with_affinity(Affinity::Integer);
                match (op, value) {
                    (Op::Eq, Cell::Int(id)) => return Ok(Candidates::Ids(vec![id])),
                    (Op::Eq, _) | (_, Cell::Null) => return Ok(Candidates::Ids(Vec::new())),
                    (_, Cell::Int(id)) => up_to = up_to.min(id),
                    _ => {}
                }
            }
            Expr::In { value, list, not: false, .. } if matches!(**value, Expr::RowId) && list.iter().all(constant) => {
                let mut ids = BTreeSet::new();
                for item in list {
                    if let Cell::Int(id) = eval(item, env)?.with_affinity(Affinity::Integer) {
                        ids.insert(id);
                    }
                }
                return Ok(Candidates::Ids(ids.into_iter().collect()));
            }
            Expr::Bin(Op::Eq, a, b, _) if constant(b) => {
                if let Expr::Col(column) = &**a {
                    bound.entry(*column).or_insert(b);
                }
            }
            _ => {}
        }
    }
    // The unique key that names the most of its leading columns.
    let mut best: Option<(usize, usize)> = None;
    for (at, key) in table.def.keys.iter().enumerate() {
        let Some(plain) = key.plain.as_ref().filter(|_| key.filter.is_none()) else { continue };
        let n = plain.iter().take_while(|column| bound.contains_key(column)).count();
        if n > best.map_or(0, |(_, n)| n) {
            best = Some((at, n));
        }
    }
    let Some((at, n)) = best else { return Ok(Candidates::UpTo(up_to)) };
    let plain = table.def.keys[at].plain.as_deref().unwrap_or_default();
    let mut prefix = Vec::with_capacity(n);
    for column in &plain[..n] {
        let value = eval(bound[column], env)?.with_affinity(table.def.columns[*column].affinity);
        if value.is_null() {
            return Ok(Candidates::Ids(Vec::new()));
        }
        prefix.push(value);
    }
    let prefix: Row = prefix.into();
    if n == plain.len() {
        return Ok(Candidates::Ids(table.keys[at].get(&prefix).copied().into_iter().collect()));
    }
    let mut ids: Vec<i64> = table.keys[at]
        .from(&prefix)
        .take_while(|(key, _)| key[..n] == prefix[..])
        .map(|(_, id)| *id)
        .collect();
    ids.sort_unstable();
    Ok(Candidates::Ids(ids))
}

/// The rows the condition admits, by number (downwards with `desc`), at
/// most `limit` of them.
fn matching(table: &Table, filter: Option<&Expr>, env: &Env<'_>, desc: bool, limit: usize) -> Result<Vec<(i64, Row)>> {
    let mut out = Vec::new();
    if limit == 0 {
        return Ok(out);
    }
    let mut take = |id: i64, row: &Row| -> Result<bool> {
        let admitted = match filter {
            Some(filter) => eval(filter, &env.on(&table.def, id, row))?.truth() == Some(true),
            None => true,
        };
        if admitted {
            out.push((id, row.clone()));
        }
        Ok(out.len() < limit)
    };
    match candidates(table, filter, env)? {
        Candidates::Ids(mut ids) => {
            if desc {
                ids.reverse();
            }
            for id in ids {
                if let Some(row) = table.rows.get(&id) {
                    if !take(id, row)? {
                        break;
                    }
                }
            }
        }
        Candidates::UpTo(up_to) => {
            let rows = table.rows.up_to(&up_to);
            let rows: Box<dyn Iterator<Item = &(i64, Row)>> = if desc { Box::new(rows.rev()) } else { Box::new(rows) };
            for (id, row) in rows {
                if !take(*id, row)? {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn count_of(expr: Option<&Expr>, env: &Env<'_>, none: usize) -> Result<usize> {
    let Some(expr) = expr else { return Ok(none) };
    match eval(expr, env)?.with_affinity(Affinity::Integer) {
        Cell::Int(v) if v >= 0 => Ok(usize::try_from(v).unwrap_or(usize::MAX)),
        Cell::Int(_) => Ok(none),
        _ => Err(SqliteError::new(MISMATCH, "datatype mismatch").into()),
    }
}

fn master_rows(catalog: &Catalog) -> Vec<(i64, Row)> {
    let tables = catalog.tables.iter().map(|table| ("table", &table.name, &table.name));
    let indexes = catalog.indexes.iter().map(|(name, table)| ("index", name, table));
    tables
        .chain(indexes)
        .enumerate()
        .map(|(i, (kind, name, table))| (i as i64 + 1, [kind, name, table].iter().map(|text| Cell::text(text)).collect::<Vec<_>>().into()))
        .collect()
}

pub fn run_select(select: &Select, run: &Run<'_>) -> Result<Vec<Vec<Cell>>> {
    let env = run.env();
    let offset = count_of(select.offset.as_ref(), &env, 0)?;
    let limit = count_of(select.limit.as_ref(), &env, usize::MAX)?;
    let filter = select.filter.as_ref();
    // By number is how the rows lie: no sorting, and no more than asked.
    let by_number = match &select.order[..] {
        [] => Some(false),
        [first, ..] if matches!(first.by, Expr::RowId) => Some(first.desc),
        _ => None,
    };
    let most = if select.aggregate || by_number.is_none() { usize::MAX } else { limit.saturating_add(offset) };
    let desc = by_number == Some(true) && !select.aggregate;
    let (def, rows) = match select.from {
        From::Nothing => (None, vec![(0, Row::default())]),
        From::Master => {
            let mut rows = master_rows(run.catalog);
            let mut error = None;
            rows.retain(|(id, row)| {
                filter.is_none_or(|filter| match eval(filter, &Env { id: *id, row, ..env }) {
                    Ok(value) => value.truth() == Some(true),
                    Err(err) => {
                        error = Some(err);
                        false
                    }
                })
            });
            if let Some(err) = error {
                return Err(err);
            }
            (None, rows)
        }
        From::Table(table) => {
            let table = &run.tables[table];
            (Some(&*table.def), matching(table, filter, &env, desc, most)?)
        }
    };
    let base = Env { def, ..env };
    let values = |env: &Env<'_>| -> Result<Vec<Cell>> { select.columns.iter().map(|column| eval(column, env)).collect() };
    let order_key = |env: &Env<'_>| -> Result<Vec<Cell>> { select.order.iter().map(|order| eval(&order.by, env)).collect() };

    let mut out: Vec<(Vec<Cell>, Vec<Cell>)> = Vec::new();
    if select.aggregate {
        let mut groups: BTreeMap<Vec<Cell>, Vec<(i64, Row)>> = BTreeMap::new();
        if select.group.is_empty() {
            groups.insert(Vec::new(), rows);
        } else {
            for (id, row) in rows {
                let key = select.group.iter().map(|by| eval(by, &Env { id, row: &row, ..base })).collect::<Result<_>>()?;
                groups.entry(key).or_default().push((id, row));
            }
        }
        for rows in groups.values() {
            let (id, first) = rows.first().map_or((0, &[] as &[Cell]), |(id, row)| (*id, &row[..]));
            // An empty group has no row to take a column of.
            let env = Env { id, row: first, group: Some(rows), def: if rows.is_empty() { None } else { base.def }, ..base };
            if let Some(having) = &select.having {
                if eval(having, &env)?.truth() != Some(true) {
                    continue;
                }
            }
            out.push((order_key(&env)?, values(&env)?));
        }
    } else {
        for (id, row) in &rows {
            let env = Env { id: *id, row, ..base };
            out.push((if by_number.is_some() { Vec::new() } else { order_key(&env)? }, values(&env)?));
        }
    }
    if by_number.is_none() || (select.aggregate && !select.order.is_empty()) {
        out.sort_by(|(a, _), (b, _)| {
            let ordered = select.order.iter().zip(a.iter().zip(b)).map(|(order, (a, b))| if order.desc { b.cmp(a) } else { a.cmp(b) });
            ordered.into_iter().find(|order| order.is_ne()).unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    Ok(out.into_iter().skip(offset).take(limit).map(|(_, values)| values).collect())
}

/// The tables a transaction has changed, and how to take back its last
/// statement.
pub struct Work {
    pub tables: Vec<Arc<Table>>,
    /// The rows it wrote, for the file.
    pub touched: BTreeSet<(usize, i64)>,
    undo: Vec<(usize, i64, Option<Row>)>,
}

impl Work {
    pub fn new(tables: Vec<Arc<Table>>) -> Work {
        Work { tables, touched: BTreeSet::new(), undo: Vec::new() }
    }

    fn set(&mut self, table: usize, id: i64, row: Option<Row>) -> Result<()> {
        let old = Arc::make_mut(&mut self.tables[table]).set(id, row)?;
        self.undo.push((table, id, old));
        self.touched.insert((table, id));
        Ok(())
    }

    /// Runs a statement; one that fails leaves nothing behind.
    pub fn execute(&mut self, stmt: &Stmt, catalog: &Catalog, params: &[Cell]) -> Result<ExecResult> {
        self.undo.clear();
        let last = match stmt {
            Stmt::Insert { table, .. } => Some((*table, self.tables[*table].last)),
            _ => None,
        };
        let result = match stmt {
            Stmt::Insert { table, columns, rows, conflict } => self.insert(*table, columns, rows, conflict, catalog, params),
            Stmt::Update { table, set, filter } => self.update(*table, set, filter.as_ref(), catalog, params),
            Stmt::Delete { table, filter } => self.delete(*table, filter.as_ref(), catalog, params),
            _ => Ok(ExecResult::default()),
        };
        if result.is_err() {
            while let Some((table, id, old)) = self.undo.pop() {
                Arc::make_mut(&mut self.tables[table]).set(id, old)?;
            }
            if let Some((table, last)) = last {
                if self.tables[table].last != last {
                    Arc::make_mut(&mut self.tables[table]).last = last;
                }
            }
        }
        result
    }

    /// Writes a row unless it would share a unique key with another one.
    fn write(&mut self, table: usize, id: i64, row: Row) -> Result<()> {
        if let Some((key, _)) = self.tables[table].conflict(id, &row)? {
            let key = &self.tables[table].def.keys[key];
            return Err(SqliteError::new(key.code, &key.conflict).into());
        }
        self.set(table, id, Some(row))
    }

    // Every statement reads what it needs before it writes, so it sees the
    // tables as they were when it began and holds no copy of one it changes.

    fn update(&mut self, table: usize, set: &[(usize, Expr)], filter: Option<&Expr>, catalog: &Catalog, params: &[Cell]) -> Result<ExecResult> {
        let now = OnceCell::new();
        let run = Run::new(catalog, &self.tables, params, &now);
        let rows = matching(&self.tables[table], filter, &run.env(), false, usize::MAX)?
            .into_iter()
            .map(|(id, row)| Ok((id, assigned(&self.tables[table].def, id, &row, set, &run.env())?)))
            .collect::<Result<Vec<_>>>()?;
        let rows_affected = rows.len() as i64;
        for (id, row) in rows {
            self.write(table, id, row)?;
        }
        Ok(ExecResult { last_insert_id: 0, rows_affected })
    }

    fn delete(&mut self, table: usize, filter: Option<&Expr>, catalog: &Catalog, params: &[Cell]) -> Result<ExecResult> {
        let now = OnceCell::new();
        let run = Run::new(catalog, &self.tables, params, &now);
        let ids: Vec<i64> = matching(&self.tables[table], filter, &run.env(), false, usize::MAX)?.into_iter().map(|(id, _)| id).collect();
        for id in &ids {
            self.set(table, *id, None)?;
        }
        Ok(ExecResult { last_insert_id: 0, rows_affected: ids.len() as i64 })
    }

    fn insert(&mut self, table: usize, columns: &[Target], rows: &[Vec<Expr>], conflict: &OnConflict, catalog: &Catalog, params: &[Cell]) -> Result<ExecResult> {
        let now = OnceCell::new();
        let def = self.tables[table].def.clone();
        let mut new = Vec::with_capacity(rows.len());
        for values in rows {
            let run = Run::new(catalog, &self.tables, params, &now);
            new.push(inserted(&def, columns, values, &run.env())?);
        }
        let mut result = ExecResult::default();
        for (id, cells) in new {
            let id = match id {
                Some(id) => id,
                // Only a table with a declared number never gives one twice.
                None if def.row_id.is_some() => next_id(self.tables[table].last)?,
                None => next_id(self.tables[table].rows.last().map_or(0, |(id, _)| *id))?,
            };
            result.rows_affected += 1;
            result.last_insert_id = id;
            if self.tables[table].rows.get(&id).is_some() {
                if !matches!(conflict, OnConflict::Replace) {
                    let name = def.row_id.map_or("rowid", |column| &def.columns[column].name);
                    return Err(SqliteError::new(CONSTRAINT_PRIMARY_KEY, &format!("UNIQUE constraint failed: {}.{name}", def.name)).into());
                }
                self.set(table, id, None)?;
            }
            let mut updated = false;
            while let Some((key, other)) = self.tables[table].conflict(id, &cells)? {
                match conflict {
                    OnConflict::Replace => self.set(table, other, None)?,
                    OnConflict::Update { key: wanted, set } if *wanted == key => {
                        let run = Run::new(catalog, &self.tables, params, &now);
                        let row = self.tables[table].rows.get(&other).cloned().unwrap_or_default();
                        let row = assigned(&def, other, &row, set, &Env { excluded: &cells, ..run.env() })?;
                        self.write(table, other, row)?;
                        updated = true;
                        break;
                    }
                    _ => return Err(SqliteError::new(def.keys[key].code, &def.keys[key].conflict).into()),
                }
            }
            if !updated {
                self.set(table, id, Some(cells))?;
            } else if def.row_id.is_some() {
                // SQLite has given the number out by then, too.
                let data = Arc::make_mut(&mut self.tables[table]);
                data.last = data.last.max(id);
                self.touched.insert((table, id));
            }
        }
        Ok(result)
    }
}

/// The row with the assignments of a SET made to it.
fn assigned(def: &TableDef, id: i64, row: &Row, set: &[(usize, Expr)], env: &Env<'_>) -> Result<Row> {
    let env = env.on(def, id, row);
    // With a cell for every column, also where an older file had fewer.
    let mut cells: Vec<Cell> = (0..def.columns.len()).map(|column| cell(def, row, column)).collect();
    for (column, expr) in set {
        cells[*column] = eval(expr, &env)?.with_affinity(def.columns[*column].affinity);
        not_null(def, *column, &cells[*column])?;
    }
    Ok(cells.into())
}

/// The row an INSERT's values make, and the number they give it.
fn inserted(def: &TableDef, columns: &[Target], values: &[Expr], env: &Env<'_>) -> Result<(Option<i64>, Row)> {
    let mut cells: Vec<Cell> = def.columns.iter().map(|column| column.default.clone()).collect();
    let mut id = None;
    for (target, value) in columns.iter().zip(values) {
        let value = eval(value, env)?;
        match target {
            Target::RowId => match value.with_affinity(Affinity::Integer) {
                Cell::Null => {}
                Cell::Int(v) => id = Some(v),
                _ => return Err(SqliteError::new(MISMATCH, "datatype mismatch").into()),
            },
            Target::Column(column) => {
                cells[*column] = value.with_affinity(def.columns[*column].affinity);
                not_null(def, *column, &cells[*column])?;
            }
        }
    }
    Ok((id, cells.into()))
}

fn next_id(last: i64) -> Result<i64> {
    last.checked_add(1).ok_or_else(|| SqliteError::new(FULL, "database or disk is full").into())
}

fn not_null(def: &TableDef, column: usize, value: &Cell) -> Result<()> {
    let column = &def.columns[column];
    if column.not_null && value.is_null() {
        return Err(SqliteError::new(CONSTRAINT_NOT_NULL, &format!("NOT NULL constraint failed: {}.{}", def.name, column.name)).into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_text_is_sqlites_strftime() {
        assert_eq!(utc_text(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(utc_text(1_797_635_539_123), "2026-12-18T23:12:19.123Z");
        assert_eq!(utc_text(951_782_400_000), "2000-02-29T00:00:00.000Z");
        assert_eq!(utc_text(4_107_542_399_999), "2100-02-28T23:59:59.999Z");
    }
}
