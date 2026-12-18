//! What the stores run on: parts of Go's `database/sql` and of
//! `modernc.org/sqlite` v1.46.1 that `internal/store` (and the
//! `internal/app` code built on it) depends on, as far as they do not
//! depend on the engine: `Exec` results, `QueryRow`/`Scan` with Go's value
//! conversions, and the error texts of both packages.
//!
//! Two engines give [`Db`] and [`Tx`]: SQLite (`sqlite.rs`, feature
//! `store-sqlite`, the default) and the file store (`fs/`, feature
//! `store-fs`) of a build without it. With both, `Db` is SQLite's.

use std::fmt;

use anyhow::Result;

use crate::goshim;

#[cfg(feature = "store-sqlite")]
pub use crate::sqlite::{Db, Tx};
#[cfg(feature = "store-sqlite")]
pub use rusqlite::types::{ToSql, ToSqlOutput, Value, ValueRef};

#[cfg(not(feature = "store-sqlite"))]
pub use crate::fs::params::{ParamError, ToSql, ToSqlOutput, Value, ValueRef};
#[cfg(not(feature = "store-sqlite"))]
pub use crate::fs::{Db, Tx};

#[cfg(feature = "store-sqlite")]
pub type ParamError = rusqlite::Error;

/// `SQLITE_BUSY`.
pub const SQLITE_BUSY: i32 = 5;
/// `SQLITE_CONSTRAINT_UNIQUE` (modernc `sqlite3.SQLITE_CONSTRAINT_UNIQUE`).
pub const SQLITE_CONSTRAINT_UNIQUE: i32 = 2067;

/// Go `sql.ErrNoRows`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrNoRows;

impl fmt::Display for ErrNoRows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sql: no rows in result set")
    }
}

impl std::error::Error for ErrNoRows {}

/// Go `sql.ErrTxDone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrTxDone;

impl fmt::Display for ErrTxDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sql: transaction has already been committed or rolled back")
    }
}

impl std::error::Error for ErrTxDone {}

/// Go `database/sql`'s `errDBClosed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrDbClosed;

impl fmt::Display for ErrDbClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sql: database is closed")
    }
}

impl std::error::Error for ErrDbClosed {}

/// Go `errors.Is(err, sql.ErrNoRows)`.
pub fn is_no_rows(err: &anyhow::Error) -> bool {
    err.chain().any(|e| e.is::<ErrNoRows>())
}

/// An error reported by SQLite, with modernc's `*sqlite.Error` text:
/// `<sqlite3_errstr(rc)>: <sqlite3_errmsg> (<rc>)`, or
/// `<sqlite3_errstr(rc)> (<rc>)` when both are the same, plus
/// ` (SQLITE_BUSY)` when rc is exactly `SQLITE_BUSY`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqliteError {
    msg: String,
    code: i32,
}

impl SqliteError {
    /// modernc `conn.errstr(rc)` with `errmsg` as `sqlite3_errmsg`.
    pub fn new(rc: i32, errmsg: &str) -> Self {
        let s = errstr(rc);
        let busy = if rc == SQLITE_BUSY { " (SQLITE_BUSY)" } else { "" };
        let msg = if errmsg == s {
            format!("{s} ({rc}){busy}")
        } else {
            format!("{s}: {errmsg} ({rc}){busy}")
        };
        SqliteError { msg, code: rc }
    }

    /// The (extended) SQLite result code, modernc `Error.Code()`.
    pub fn code(&self) -> i32 {
        self.code
    }
}

impl fmt::Display for SqliteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for SqliteError {}

/// Go `errors.As(err, &sqliteErrorCoder)`: the code of the first SQLite
/// error in the chain.
pub fn sqlite_error_code(err: &anyhow::Error) -> Option<i32> {
    err.chain()
        .find_map(|e| e.downcast_ref::<SqliteError>())
        .map(SqliteError::code)
}

/// SQLite `sqlite3_errstr`.
pub fn errstr(rc: i32) -> &'static str {
    const MSG: [Option<&str>; 29] = [
        Some("not an error"),
        Some("SQL logic error"),
        None,
        Some("access permission denied"),
        Some("query aborted"),
        Some("database is locked"),
        Some("database table is locked"),
        Some("out of memory"),
        Some("attempt to write a readonly database"),
        Some("interrupted"),
        Some("disk I/O error"),
        Some("database disk image is malformed"),
        Some("unknown operation"),
        Some("database or disk is full"),
        Some("unable to open database file"),
        Some("locking protocol"),
        None,
        Some("database schema has changed"),
        Some("string or blob too big"),
        Some("constraint failed"),
        Some("datatype mismatch"),
        Some("bad parameter or other API misuse"),
        None,
        Some("authorization denied"),
        None,
        Some("column index out of range"),
        Some("file is not a database"),
        Some("notification message"),
        Some("warning message"),
    ];
    match rc {
        516 => "abort due to ROLLBACK",
        100 => "another row available",
        101 => "no more rows available",
        _ => {
            let primary = (rc & 0xff) as usize;
            MSG.get(primary).copied().flatten().unwrap_or("unknown error")
        }
    }
}

/// Result of `Exec`: `sqlite3_last_insert_rowid` and `sqlite3_changes`
/// right after the statement's first step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExecResult {
    pub last_insert_id: i64,
    pub rows_affected: i64,
}

/// Binds raw bytes as TEXT, the way Go binds a `string` that need not be
/// valid UTF-8 (for example one cut at a byte limit).
pub struct GoText<'a>(pub &'a [u8]);

impl ToSql for GoText<'_> {
    fn to_sql(&self) -> std::result::Result<ToSqlOutput<'_>, ParamError> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Text(self.0)))
    }
}

/// One result row, scanned with Go `database/sql` conversion rules
/// (`convertAssign`) and Go's `Scan` error texts.
pub struct GoRow<'a> {
    row: EngineRow<'a>,
}

enum EngineRow<'a> {
    #[cfg(feature = "store-sqlite")]
    Sqlite(&'a rusqlite::Row<'a>),
    #[cfg(feature = "store-fs")]
    Cells(&'a [String], &'a [crate::fs::value::Cell]),
}

impl<'a> GoRow<'a> {
    #[cfg(feature = "store-sqlite")]
    pub(crate) fn sqlite(row: &'a rusqlite::Row<'a>) -> GoRow<'a> {
        GoRow { row: EngineRow::Sqlite(row) }
    }

    #[cfg(feature = "store-fs")]
    pub(crate) fn cells(names: &'a [String], cells: &'a [crate::fs::value::Cell]) -> GoRow<'a> {
        GoRow { row: EngineRow::Cells(names, cells) }
    }
}

impl GoRow<'_> {
    /// Number of result columns.
    pub fn column_count(&self) -> usize {
        match &self.row {
            #[cfg(feature = "store-sqlite")]
            EngineRow::Sqlite(row) => row.as_ref().column_count(),
            #[cfg(feature = "store-fs")]
            EngineRow::Cells(names, _) => names.len(),
        }
    }

    /// Column name as SQLite reports it (`rows.Columns()`).
    pub fn column_name(&self, idx: usize) -> String {
        match &self.row {
            #[cfg(feature = "store-sqlite")]
            EngineRow::Sqlite(row) => row.as_ref().column_name(idx).map(str::to_string).unwrap_or_default(),
            #[cfg(feature = "store-fs")]
            EngineRow::Cells(names, _) => names.get(idx).cloned().unwrap_or_default(),
        }
    }

    /// The raw driver value.
    pub fn value(&self, idx: usize) -> Result<ValueRef<'_>> {
        match &self.row {
            #[cfg(feature = "store-sqlite")]
            EngineRow::Sqlite(row) => row.get_ref(idx).map_err(crate::sqlite::map_err),
            #[cfg(feature = "store-fs")]
            EngineRow::Cells(_, cells) => cells.get(idx).map(|cell| cell.as_ref()).ok_or_else(|| anyhow::anyhow!("Invalid column index: {idx}")),
        }
    }

    fn scan_error(&self, idx: usize, err: String) -> anyhow::Error {
        anyhow::anyhow!(
            "sql: Scan error on column index {idx}, name {}: {err}",
            goshim::quote(&self.column_name(idx))
        )
    }

    fn convert_signed(&self, idx: usize, kind: &str) -> Result<i64> {
        let value = self.value(idx)?;
        match value {
            ValueRef::Integer(v) => Ok(v),
            ValueRef::Null => Err(self.scan_error(idx, format!("converting NULL to {kind} is unsupported"))),
            other => {
                let s = as_string(other);
                goshim::parse_int(&s).map_err(|e| {
                    self.scan_error(
                        idx,
                        format!(
                            "converting driver.Value type {} ({}) to a {kind}: {e}",
                            go_type_name(other),
                            goshim::quote_bytes(&s)
                        ),
                    )
                })
            }
        }
    }

    /// Scan into a Go `int`.
    pub fn int(&self, idx: usize) -> Result<i64> {
        self.convert_signed(idx, "int")
    }

    /// Scan into a Go `int64`.
    pub fn int64(&self, idx: usize) -> Result<i64> {
        self.convert_signed(idx, "int64")
    }

    /// Scan into a Go `uint64`.
    pub fn uint64(&self, idx: usize) -> Result<u64> {
        let value = self.value(idx)?;
        if let ValueRef::Null = value {
            return Err(self.scan_error(idx, "converting NULL to uint64 is unsupported".to_string()));
        }
        let s = as_string(value);
        goshim::parse_uint(&s).map_err(|e| {
            self.scan_error(
                idx,
                format!(
                    "converting driver.Value type {} ({}) to a uint64: {e}",
                    go_type_name(value),
                    goshim::quote_bytes(&s)
                ),
            )
        })
    }

    /// Scan into a Go `string`. Text that is not valid UTF-8 is converted
    /// lossily (Go keeps the raw bytes).
    pub fn string(&self, idx: usize) -> Result<String> {
        match self.value(idx)? {
            ValueRef::Null => Err(self.scan_error(idx, "converting NULL to string is unsupported".to_string())),
            other => Ok(bytes_to_string(as_string(other))),
        }
    }

    /// Scan into a Go `sql.NullString`.
    pub fn null_string(&self, idx: usize) -> Result<Option<String>> {
        match self.value(idx)? {
            ValueRef::Null => Ok(None),
            other => Ok(Some(bytes_to_string(as_string(other)))),
        }
    }
}

pub(crate) fn bytes_to_string(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

/// Go `database/sql.asString` for a driver value.
fn as_string(value: ValueRef<'_>) -> Vec<u8> {
    match value {
        ValueRef::Null => b"<nil>".to_vec(),
        ValueRef::Integer(v) => v.to_string().into_bytes(),
        ValueRef::Real(v) => goshim::format_float_g(v).into_bytes(),
        ValueRef::Text(b) | ValueRef::Blob(b) => b.to_vec(),
    }
}

/// Go `%T` of the modernc driver value.
fn go_type_name(value: ValueRef<'_>) -> &'static str {
    match value {
        ValueRef::Null => "<nil>",
        ValueRef::Integer(_) => "int64",
        ValueRef::Real(_) => "float64",
        ValueRef::Text(_) => "string",
        ValueRef::Blob(_) => "[]uint8",
    }
}

/// What Go code calls through `store.RuleStore`: an `*sql.DB` or an
/// `*sql.Tx`.
pub trait RuleStore {
    /// Go `Exec`.
    fn exec(&self, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult>;

    /// Go `Query`: calls `each` per row until it returns `Ok(false)`.
    fn query(
        &self,
        query: &str,
        args: &[&dyn ToSql],
        each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>,
    ) -> Result<()>;
}

impl<T: RuleStore + ?Sized> RuleStore for &T {
    fn exec(&self, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult> {
        (**self).exec(query, args)
    }

    fn query(
        &self,
        query: &str,
        args: &[&dyn ToSql],
        each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>,
    ) -> Result<()> {
        (**self).query(query, args, each)
    }
}

/// Go `QueryRow(...).Scan(...)`: `scan` sees the first row; no row is
/// `ErrNoRows`.
pub fn query_row<T>(
    db: &dyn RuleStore,
    query: &str,
    args: &[&dyn ToSql],
    scan: impl FnOnce(&GoRow<'_>) -> Result<T>,
) -> Result<T> {
    let mut scan = Some(scan);
    let mut out = None;
    db.query(query, args, &mut |row| {
        if let Some(scan) = scan.take() {
            out = Some(scan(row)?);
        }
        Ok(false)
    })?;
    out.ok_or_else(|| ErrNoRows.into())
}

/// Go `Query` + `for rows.Next() { Scan }` + `rows.Err()`.
pub fn query_rows<T>(
    db: &dyn RuleStore,
    query: &str,
    args: &[&dyn ToSql],
    mut scan: impl FnMut(&GoRow<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let mut out = Vec::new();
    db.query(query, args, &mut |row| {
        out.push(scan(row)?);
        Ok(true)
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errstr_matches_sqlite() {
        assert_eq!(errstr(2067), "constraint failed");
        assert_eq!(errstr(1), "SQL logic error");
        assert_eq!(errstr(516), "abort due to ROLLBACK");
        assert_eq!(errstr(2), "unknown error");
        assert_eq!(
            SqliteError::new(5, "database is locked").to_string(),
            "database is locked (5) (SQLITE_BUSY)"
        );
    }
}
