//! The tables in memory: what `db.rs` declares about each (columns, keys)
//! and its rows by number.

use std::sync::Arc;

use anyhow::Result;

use super::exec::{eval, Env};
use super::map::Map;
use super::parse::{self, Expr};
use super::value::{Affinity, Cell};
use crate::db::{SCHEMA, SCHEMA_CONSTRAINT_INDEXES, SCHEMA_INDEXES};

/// `SQLITE_CONSTRAINT_PRIMARYKEY`.
const CONSTRAINT_PRIMARY_KEY: i32 = 1555;

/// A row's cells in the order of its table's columns. One read from a file
/// that knew fewer columns is shorter: [`cell`] gives the rest.
pub type Row = Arc<[Cell]>;

#[derive(Debug, Clone)]
pub struct Column {
    pub name: String,
    pub affinity: Affinity,
    pub not_null: bool,
    pub default: Cell,
}

/// A unique key: the PRIMARY KEY of a table without a row number, or a
/// unique index.
#[derive(Debug, Clone)]
pub struct Key {
    pub columns: Vec<Expr>,
    /// The columns, where every part is one.
    pub plain: Option<Vec<usize>>,
    /// Rows outside it are not in the index.
    pub filter: Option<Expr>,
    pub code: i32,
    /// SQLite's words for a conflict.
    pub conflict: String,
}

#[derive(Debug, Clone)]
pub struct TableDef {
    pub name: String,
    pub columns: Vec<Column>,
    /// The columns this build declares; a newer build's file can have more,
    /// which are kept behind them.
    pub declared: usize,
    /// The INTEGER PRIMARY KEY: another name of the row's number. Its cell
    /// stays NULL.
    pub row_id: Option<usize>,
    pub keys: Vec<Key>,
}

impl TableDef {
    pub fn column(&self, name: &str) -> Option<usize> {
        self.columns[..self.declared].iter().position(|column| column.name.eq_ignore_ascii_case(name))
    }

    /// The unique key on exactly these columns.
    pub fn key_on(&self, names: &[String]) -> Option<usize> {
        let columns: Option<Vec<usize>> = names.iter().map(|name| self.column(name)).collect();
        let columns = columns?;
        self.keys.iter().position(|key| key.filter.is_none() && key.plain.as_ref() == Some(&columns))
    }

    /// A table only a file knows: kept as it is, for the build that does.
    pub fn unknown(name: &str, columns: &[String]) -> TableDef {
        TableDef { name: name.to_string(), columns: columns.iter().map(|name| unknown_column(name)).collect(), declared: 0, row_id: None, keys: Vec::new() }
    }
}

pub fn unknown_column(name: &str) -> Column {
    Column { name: name.to_string(), affinity: Affinity::None, not_null: false, default: Cell::Null }
}

pub fn cell(def: &TableDef, row: &[Cell], column: usize) -> Cell {
    match row.get(column) {
        Some(Cell::Null) | None if def.columns[column].not_null => def.columns[column].default.clone(),
        Some(cell) => cell.clone(),
        None => Cell::Null,
    }
}

/// The tables statements can name.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    pub tables: Vec<Arc<TableDef>>,
    /// The named indexes and their tables, for `sqlite_master`.
    pub indexes: Vec<(String, String)>,
}

impl Catalog {
    pub fn find(&self, name: &str) -> Option<(usize, Arc<TableDef>)> {
        let at = self.tables.iter().position(|table| table.name.eq_ignore_ascii_case(name))?;
        Some((at, self.tables[at].clone()))
    }

    /// The tables and keys `db.rs` declares.
    pub fn declared() -> Result<Catalog> {
        let mut defs: Vec<TableDef> = SCHEMA.iter().map(|(name, columns)| table_def(name, columns)).collect::<Result<_>>()?;
        let mut indexes: Vec<(String, String)> = SCHEMA_INDEXES.iter().map(|index| (index.name.to_string(), index.table.to_string())).collect();
        for index in SCHEMA_CONSTRAINT_INDEXES {
            let wrong = || anyhow::anyhow!("index {}: not a unique index on a table", index.name);
            let (_, rest) = index.create_sql.split_once(" ON ").ok_or_else(wrong)?;
            let (table, rest) = rest.split_once('(').ok_or_else(wrong)?;
            let (columns, filter) = match rest.split_once(") WHERE ") {
                Some((columns, filter)) => (columns, Some(filter)),
                None => (rest.strip_suffix(')').ok_or_else(wrong)?, None),
            };
            let def = defs.iter_mut().find(|def| def.name == table.trim()).ok_or_else(wrong)?;
            let row = Arc::new(def.clone());
            let columns = parse::parse_row_list(columns, &row)?;
            let filter = match filter {
                Some(filter) => parse::parse_row_list(filter, &row)?.pop(),
                None => None,
            };
            let key = unique_key(&row, columns, filter, crate::sql::SQLITE_CONSTRAINT_UNIQUE, index.name);
            // A row that breaks several fails on the newest, as in SQLite.
            def.keys.insert(0, key);
            indexes.push((index.name.to_string(), table.trim().to_string()));
        }
        Ok(Catalog { tables: defs.into_iter().map(Arc::new).collect(), indexes })
    }
}

fn unique_key(def: &TableDef, columns: Vec<Expr>, filter: Option<Expr>, code: i32, index: &str) -> Key {
    let plain: Option<Vec<usize>> = columns.iter().map(|column| if let Expr::Col(i) = column { Some(*i) } else { None }).collect();
    let conflict = match &plain {
        Some(columns) => columns.iter().map(|i| format!("{}.{}", def.name, def.columns[*i].name)).collect::<Vec<_>>().join(", "),
        None => format!("index '{index}'"),
    };
    Key { columns, plain, filter, code, conflict: format!("UNIQUE constraint failed: {conflict}") }
}

/// Reads `(name, type and constraints)` pairs, as `db.rs` writes them.
fn table_def(name: &str, declared: &[(&str, &str)]) -> Result<TableDef> {
    let mut def = TableDef { name: name.to_string(), columns: Vec::new(), declared: declared.len(), row_id: None, keys: Vec::new() };
    let mut primary: Vec<String> = Vec::new();
    for (column, text) in declared {
        // The last column can carry the table's own PRIMARY KEY clause.
        let (text, key) = match text.split_once(", PRIMARY KEY (") {
            Some((text, key)) => (text, key.strip_suffix(')')),
            None => (*text, None),
        };
        if let Some(key) = key {
            primary = key.split(',').map(|name| name.trim().to_string()).collect();
        }
        let affinity = match text.split(' ').next() {
            Some("INTEGER") => Affinity::Integer,
            Some("TEXT") => Affinity::Text,
            _ => anyhow::bail!("column {name}.{column}: unknown type in {text:?}"),
        };
        if text.contains("PRIMARY KEY") {
            if affinity == Affinity::Integer {
                def.row_id = Some(def.columns.len());
            } else {
                primary = vec![column.to_string()];
            }
        }
        let default = match text.split_once(" DEFAULT ") {
            Some((_, value)) => match value.strip_prefix('\'').and_then(|value| value.strip_suffix('\'')) {
                Some(text) => Cell::text(text),
                None => Cell::Int(value.parse().map_err(|_| anyhow::anyhow!("column {name}.{column}: unknown default {value:?}"))?),
            },
            None => Cell::Null,
        };
        def.columns.push(Column { name: column.to_string(), affinity, not_null: text.contains("NOT NULL"), default });
    }
    if !primary.is_empty() {
        let columns: Option<Vec<Expr>> = primary.iter().map(|name| def.column(name).map(Expr::Col)).collect();
        let columns = columns.ok_or_else(|| anyhow::anyhow!("table {name}: its primary key names an unknown column"))?;
        let key = unique_key(&def, columns, None, CONSTRAINT_PRIMARY_KEY, "");
        def.keys.push(key);
    }
    Ok(def)
}

#[derive(Debug, Clone)]
pub struct Table {
    pub def: Arc<TableDef>,
    pub rows: Map<i64, Row>,
    /// The highest number a row was ever given.
    pub last: i64,
    /// Per unique key: whose row has it.
    pub keys: Vec<Map<Row, i64>>,
}

impl Table {
    pub fn new(def: Arc<TableDef>) -> Table {
        let keys = vec![Map::default(); def.keys.len()];
        Table { def, rows: Map::default(), last: 0, keys }
    }

    /// The row's entry in a unique key; none when it is outside the index
    /// or has a NULL in it, which no other row conflicts with.
    pub fn key_of(&self, key: usize, id: i64, row: &[Cell]) -> Result<Option<Row>> {
        let key = &self.def.keys[key];
        let env = Env::row(&self.def, id, row);
        if let Some(filter) = &key.filter {
            if eval(filter, &env)?.truth() != Some(true) {
                return Ok(None);
            }
        }
        let cells: Row = key.columns.iter().map(|column| eval(column, &env)).collect::<Result<_>>()?;
        Ok((!cells.iter().any(Cell::is_null)).then_some(cells))
    }

    /// The first unique key the row would share with another one.
    pub fn conflict(&self, id: i64, row: &[Cell]) -> Result<Option<(usize, i64)>> {
        for key in 0..self.keys.len() {
            if let Some(cells) = self.key_of(key, id, row)? {
                if let Some(other) = self.keys[key].get(&cells).filter(|other| **other != id) {
                    return Ok(Some((key, *other)));
                }
            }
        }
        Ok(None)
    }

    /// Puts, replaces or removes a row; gives the one that was there.
    pub fn set(&mut self, id: i64, row: Option<Row>) -> Result<Option<Row>> {
        let old = match &row {
            Some(row) => self.rows.insert(id, row.clone()),
            None => self.rows.remove(&id),
        };
        for key in 0..self.keys.len() {
            let before = old.as_ref().map(|old| self.key_of(key, id, old)).transpose()?.flatten();
            let after = row.as_ref().map(|row| self.key_of(key, id, row)).transpose()?.flatten();
            if before == after {
                continue;
            }
            if let Some(before) = before {
                if self.keys[key].get(&before) == Some(&id) {
                    self.keys[key].remove(&before);
                }
            }
            if let Some(after) = after {
                self.keys[key].insert(after, id);
            }
        }
        if row.is_some() {
            self.last = self.last.max(id);
        }
        Ok(old)
    }
}
