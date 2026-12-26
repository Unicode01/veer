//! The SQLite engine: the parts of Go `database/sql` and
//! `modernc.org/sqlite` v1.46.1 the stores depend on for their connections:
//! the DSN options (`_pragma`, `_txlock`, `vfs`, ...), how a connection is
//! opened, the connection pool (unbounded open connections, two idle by
//! default) and transactions (`begin <txlock>`, `commit`, `rollback`).
//!
//! The SQLite library differs: modernc.org/sqlite v1.46.1 is SQLite 3.51.2,
//! the bundled rusqlite one is newer. The file format and every SQL feature
//! the store uses are the same; the only default that differs is
//! `foreign_keys` (on in rusqlite's bundled build, off in modernc), which
//! every connection switches off before the DSN pragmas run.

use std::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::Result;
use rusqlite::{Connection, OpenFlags};

use crate::goshim;
use crate::sql::{bytes_to_string, errstr, ErrDbClosed, ErrTxDone, ExecResult, GoRow, RuleStore, SqliteError, ToSql};

/// Converts a rusqlite error into the error modernc would have returned.
pub(crate) fn map_err(err: rusqlite::Error) -> anyhow::Error {
    match err {
        rusqlite::Error::SqliteFailure(e, msg) => {
            let rc = e.extended_code;
            let errmsg = msg.unwrap_or_else(|| errstr(rc).to_string());
            SqliteError::new(rc, &errmsg).into()
        }
        rusqlite::Error::SqlInputError { error, msg, .. } => {
            SqliteError::new(error.extended_code, &msg).into()
        }
        other => anyhow::Error::new(other),
    }
}

/// modernc `stmt.exec` for a single statement: bind, step once, read the
/// result, reset.
fn exec_on(conn: &Connection, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult> {
    let mut stmt = conn.prepare_cached(query).map_err(map_err)?;
    let mut rows = stmt.query(args).map_err(map_err)?;
    rows.next().map_err(map_err)?;
    let result = ExecResult {
        last_insert_id: conn.last_insert_rowid(),
        rows_affected: conn.changes() as i64,
    };
    drop(rows);
    Ok(result)
}

fn query_on(
    conn: &Connection,
    query: &str,
    args: &[&dyn ToSql],
    each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>,
) -> Result<()> {
    let mut stmt = conn.prepare_cached(query).map_err(map_err)?;
    let mut rows = stmt.query(args).map_err(map_err)?;
    while let Some(row) = rows.next().map_err(map_err)? {
        if !each(&GoRow::sqlite(row))? {
            break;
        }
    }
    Ok(())
}

/// modernc `tx.exec` (`sqlite3_exec`).
fn exec_script(conn: &Connection, sql: &str) -> Result<()> {
    conn.execute_batch(sql).map_err(map_err)
}

/// A parsed modernc DSN.
struct Dsn {
    filename: String,
    vfs: String,
    pragmas: Vec<String>,
    txlock: String,
    validate: Vec<(String, String)>,
}

/// Go `url.QueryUnescape`.
fn query_unescape(s: &str) -> Result<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                    let end = (i + 3).min(b.len());
                    let bad = String::from_utf8_lossy(&b[i..end]).into_owned();
                    anyhow::bail!("invalid URL escape {}", goshim::quote(&bad));
                }
                let hex = std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or("00");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(0));
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Ok(bytes_to_string(out))
}

/// Go `url.ParseQuery`, keeping the order of the pairs.
fn parse_query(query: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    let mut first_err: Option<anyhow::Error> = None;
    for key in query.split('&') {
        if key.contains(';') {
            first_err = Some(anyhow::anyhow!("invalid semicolon separator in query"));
            continue;
        }
        if key.is_empty() {
            continue;
        }
        let (k, v) = key.split_once('=').unwrap_or((key, ""));
        let k = match query_unescape(k) {
            Ok(k) => k,
            Err(e) => {
                first_err.get_or_insert(e);
                continue;
            }
        };
        let v = match query_unescape(v) {
            Ok(v) => v,
            Err(e) => {
                first_err.get_or_insert(e);
                continue;
            }
        };
        out.push((k, v));
    }
    match first_err {
        Some(e) => Err(e),
        None => Ok(out),
    }
}

/// modernc `newConn` DSN handling (`getVFSName`, filename split,
/// `applyQueryParams`).
fn parse_dsn(dsn: &str) -> Result<Dsn> {
    let mut filename = dsn.to_string();
    let mut query = "";
    if let Some(pos) = dsn.find('?') {
        if pos >= 1 {
            query = &dsn[pos + 1..];
            if !dsn.starts_with("file:") {
                filename = dsn[..pos].to_string();
            }
        }
    }
    let params = parse_query(query)?;
    let mut vfs = String::new();
    let vfs_values: Vec<&str> = params
        .iter()
        .filter(|(k, _)| k == "vfs")
        .map(|(_, v)| v.as_str())
        .collect();
    for v in &vfs_values {
        if !vfs.is_empty() && vfs != *v {
            anyhow::bail!("conflicting vfs query parameters: [{}]", vfs_values.join(" "));
        }
        vfs = v.to_string();
    }
    let mut pragmas: Vec<String> = params
        .iter()
        .filter(|(k, _)| k == "_pragma")
        .map(|(_, v)| v.clone())
        .collect();
    // busy_timeout first, the rest in lexicographic order, case insensitive.
    pragmas.sort_by(|a, b| {
        let x = a.trim().to_lowercase();
        let y = b.trim().to_lowercase();
        let xb = x.starts_with("busy_timeout");
        let yb = y.starts_with("busy_timeout");
        match (xb, yb) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => x.cmp(&y),
        }
    });
    let get = |key: &str| {
        params
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let validate = ["_time_format", "_time_integer_format", "_txlock", "_inttotime", "_texttotime"]
        .iter()
        .map(|k| (k.to_string(), get(k)))
        .collect();
    Ok(Dsn {
        filename,
        vfs,
        pragmas,
        txlock: get("_txlock"),
        validate,
    })
}

/// The checks modernc `applyQueryParams` runs after the pragmas.
fn validate_query_params(dsn: &Dsn) -> Result<()> {
    for (key, value) in &dsn.validate {
        if value.is_empty() {
            continue;
        }
        match key.as_str() {
            "_time_format" => {
                if value != "sqlite" {
                    anyhow::bail!("unknown _time_format {}", goshim::quote(value));
                }
            }
            "_time_integer_format" => {
                if !matches!(value.as_str(), "unix" | "unix_milli" | "unix_micro" | "unix_nano") {
                    anyhow::bail!("unknown _time_integer_format {}", goshim::quote(value));
                }
            }
            "_txlock" => {
                let lower = value.to_lowercase();
                if !matches!(lower.as_str(), "deferred" | "immediate" | "exclusive") {
                    anyhow::bail!("unknown _txlock {}", goshim::quote(value));
                }
            }
            "_inttotime" | "_texttotime" => {
                if !matches!(
                    value.as_str(),
                    "1" | "t" | "T" | "TRUE" | "true" | "True" | "0" | "f" | "F" | "FALSE" | "false" | "False"
                ) {
                    anyhow::bail!(
                        "unknown {key} {}, must be 1, t, T, TRUE, true, True, 0, f, F, FALSE, false, False",
                        goshim::quote(value)
                    );
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// modernc `newConn`: open with READWRITE|CREATE|FULLMUTEX|URI, extended
/// result codes on, then the DSN pragmas.
fn open_conn(dsn: &Dsn) -> Result<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_FULL_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let opened = if dsn.vfs.is_empty() {
        Connection::open_with_flags(&dsn.filename, flags)
    } else {
        Connection::open_with_flags_and_vfs(&dsn.filename, flags, dsn.vfs.as_str())
    };
    let conn = opened.map_err(|e| match e {
        // modernc builds the error before it has a handle, so
        // sqlite3_errmsg(NULL) says "out of memory"; the code is the
        // primary one because modernc opens without SQLITE_OPEN_EXRESCODE.
        rusqlite::Error::SqliteFailure(e, _) => SqliteError::new(e.extended_code & 0xff, "out of memory").into(),
        other => map_err(other),
    })?;
    // Undo rusqlite's own defaults so the connection starts like modernc's:
    // no busy handler, and foreign keys off (rusqlite's bundled SQLite is
    // built with SQLITE_DEFAULT_FOREIGN_KEYS=1).
    conn.busy_timeout(Duration::ZERO).map_err(map_err)?;
    exec_on(&conn, "PRAGMA foreign_keys = OFF", &[])?;
    for pragma in &dsn.pragmas {
        exec_on(&conn, &format!("pragma {pragma}"), &[])?;
    }
    validate_query_params(dsn)?;
    Ok(conn)
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct PoolState {
    idle: Vec<Connection>,
    num_open: usize,
    max_open: usize,
    max_idle: usize,
    closed: bool,
}

struct Pool {
    dsn: String,
    /// The DSN parsed once; Go parses it again for every connection with
    /// the same result.
    parsed: std::result::Result<Dsn, String>,
    state: Mutex<PoolState>,
    available: Condvar,
}

impl Pool {
    fn parsed(&self) -> Result<&Dsn> {
        self.parsed.as_ref().map_err(|e| anyhow::anyhow!("{e}"))
    }
}

/// Go `database/sql`'s `defaultMaxIdleConns`.
const DEFAULT_MAX_IDLE_CONNS: usize = 2;

/// Go `*sql.DB` opened with the modernc `sqlite` driver: a pool of
/// connections, each opened from the DSN.
#[derive(Clone)]
pub struct Db {
    pool: Arc<Pool>,
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db").field("dsn", &self.pool.dsn).finish()
    }
}

impl Db {
    /// The identity of this pool, shared by its clones: what comparing two
    /// Go `*sql.DB` pointers tells (map keys per database handle).
    pub fn pool_id(&self) -> usize {
        Arc::as_ptr(&self.pool) as usize
    }
}

/// A pooled connection; returns itself to the pool when dropped.
struct PooledConn {
    conn: Option<Connection>,
    pool: Arc<Pool>,
}

impl PooledConn {
    fn conn(&self) -> &Connection {
        self.conn.as_ref().expect("pooled connection present")
    }
}

impl Drop for PooledConn {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else { return };
        // A connection never goes back with a transaction open.
        if !conn.is_autocommit() {
            let _ = conn.execute_batch("rollback");
        }
        let mut st = lock(&self.pool.state);
        let keep = !st.closed && st.idle.len() < st.max_idle && conn.is_autocommit();
        if keep {
            st.idle.push(conn);
            drop(st);
        } else {
            st.num_open -= 1;
            drop(st);
            drop(conn);
        }
        self.pool.available.notify_one();
    }
}

impl Db {
    /// Go `sql.Open("sqlite", dsn)`: nothing is opened until first use.
    pub fn open(dsn: &str) -> Db {
        Db {
            pool: Arc::new(Pool {
                dsn: dsn.to_string(),
                parsed: parse_dsn(dsn).map_err(|e| format!("{e:#}")),
                state: Mutex::new(PoolState {
                    idle: Vec::new(),
                    num_open: 0,
                    max_open: 0,
                    max_idle: DEFAULT_MAX_IDLE_CONNS,
                    closed: false,
                }),
                available: Condvar::new(),
            }),
        }
    }

    /// Go `DB.SetMaxOpenConns`.
    pub fn set_max_open_conns(&self, n: i64) {
        let mut st = lock(&self.pool.state);
        st.max_open = n.max(0) as usize;
        if st.max_open > 0 && st.max_idle > st.max_open {
            st.max_idle = st.max_open;
        }
        let excess = Self::trim_idle(&mut st);
        drop(st);
        drop(excess);
        self.pool.available.notify_all();
    }

    /// Go `DB.SetMaxIdleConns`.
    pub fn set_max_idle_conns(&self, n: i64) {
        let mut st = lock(&self.pool.state);
        st.max_idle = n.max(0) as usize;
        if st.max_open > 0 && st.max_idle > st.max_open {
            st.max_idle = st.max_open;
        }
        let excess = Self::trim_idle(&mut st);
        drop(st);
        drop(excess);
    }

    fn trim_idle(st: &mut PoolState) -> Vec<Connection> {
        let mut excess = Vec::new();
        while st.idle.len() > st.max_idle {
            if let Some(c) = st.idle.pop() {
                st.num_open -= 1;
                excess.push(c);
            }
        }
        excess
    }

    fn conn(&self) -> Result<PooledConn> {
        let mut st = lock(&self.pool.state);
        loop {
            if st.closed {
                return Err(ErrDbClosed.into());
            }
            if let Some(conn) = st.idle.pop() {
                return Ok(PooledConn {
                    conn: Some(conn),
                    pool: Arc::clone(&self.pool),
                });
            }
            if st.max_open == 0 || st.num_open < st.max_open {
                st.num_open += 1;
                break;
            }
            st = self.pool.available.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        drop(st);
        let opened = self.pool.parsed().and_then(open_conn);
        match opened {
            Ok(conn) => Ok(PooledConn {
                conn: Some(conn),
                pool: Arc::clone(&self.pool),
            }),
            Err(e) => {
                lock(&self.pool.state).num_open -= 1;
                self.pool.available.notify_one();
                Err(e)
            }
        }
    }

    /// Go `DB.Begin`: `begin`, or `begin <_txlock>` when the DSN set one.
    pub fn begin(&self) -> Result<Tx> {
        let pc = self.conn()?;
        let txlock = self.pool.parsed()?.txlock.as_str();
        let sql = if txlock.is_empty() { "begin".to_string() } else { format!("begin {txlock}") };
        exec_script(pc.conn(), &sql)?;
        Ok(Tx { conn: Some(pc) })
    }

    /// Go `DB.Close`: closes the idle connections; connections in use close
    /// when released. Later calls fail with "sql: database is closed".
    pub fn close(&self) -> Result<()> {
        let idle = {
            let mut st = lock(&self.pool.state);
            st.closed = true;
            let idle = std::mem::take(&mut st.idle);
            st.num_open -= idle.len();
            idle
        };
        self.pool.available.notify_all();
        let mut result = Ok(());
        for conn in idle {
            if let Err((_, e)) = conn.close() {
                result = Err(map_err(e));
            }
        }
        result
    }
}

impl RuleStore for Db {
    fn exec(&self, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult> {
        let pc = self.conn()?;
        exec_on(pc.conn(), query, args)
    }

    fn query(
        &self,
        query: &str,
        args: &[&dyn ToSql],
        each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>,
    ) -> Result<()> {
        let pc = self.conn()?;
        query_on(pc.conn(), query, args, each)
    }
}

/// Go `*sql.Tx`. Dropping it without `commit` rolls back, like the
/// `defer tx.Rollback()` every Go caller has.
pub struct Tx {
    conn: Option<PooledConn>,
}

impl fmt::Debug for Tx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tx").field("done", &self.conn.is_none()).finish()
    }
}

impl Tx {
    fn pc(&self) -> Result<&PooledConn> {
        self.conn.as_ref().ok_or_else(|| ErrTxDone.into())
    }

    /// Go `Tx.Commit`. On failure modernc rolls back if the connection is
    /// still inside the transaction.
    pub fn commit(mut self) -> Result<()> {
        let pc = self.conn.take().ok_or(ErrTxDone)?;
        let result = exec_script(pc.conn(), "commit");
        if result.is_err() && !pc.conn().is_autocommit() {
            let _ = exec_script(pc.conn(), "rollback");
        }
        result
    }

    /// Go `Tx.Rollback`.
    pub fn rollback(mut self) -> Result<()> {
        let pc = self.conn.take().ok_or(ErrTxDone)?;
        exec_script(pc.conn(), "rollback")
    }
}

impl Drop for Tx {
    fn drop(&mut self) {
        if let Some(pc) = self.conn.take() {
            let _ = exec_script(pc.conn(), "rollback");
        }
    }
}

impl RuleStore for Tx {
    fn exec(&self, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult> {
        exec_on(self.pc()?.conn(), query, args)
    }

    fn query(
        &self,
        query: &str,
        args: &[&dyn ToSql],
        each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>,
    ) -> Result<()> {
        query_on(self.pc()?.conn(), query, args, each)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dsn_parsing_matches_modernc() {
        let dsn = parse_dsn("forward.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_txlock=immediate").unwrap();
        assert_eq!(dsn.filename, "forward.db");
        assert_eq!(dsn.pragmas, vec!["busy_timeout(5000)", "journal_mode(WAL)"]);
        assert_eq!(dsn.txlock, "immediate");
        let dsn = parse_dsn("file::memory:?cache=shared").unwrap();
        assert_eq!(dsn.filename, "file::memory:?cache=shared");
        let dsn = parse_dsn("?x=1").unwrap();
        assert_eq!(dsn.filename, "?x=1");
        assert_eq!(
            parse_dsn("a.db?_pragma=%zz").err().map(|e| format!("{e:#}")),
            Some(r#"invalid URL escape "%zz""#.to_string())
        );
        let dsn = parse_dsn("a.db?_txlock=bogus").unwrap();
        assert_eq!(
            validate_query_params(&dsn).err().map(|e| format!("{e:#}")),
            Some(r#"unknown _txlock "bogus""#.to_string())
        );
    }
}
