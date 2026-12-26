//! The store without SQLite (`store-fs`): the same tables, the same SQL in
//! the `db_*` modules and the same errors, over rows in memory and one file
//! they are appended to (`file.rs`).
//!
//! What the stores rely on and SQLite's WAL mode gives:
//!
//! - a transaction is whole or not there, also after a power loss, and it
//!   is on disk before it counts;
//! - one writer at a time, in this process and among all of them (`flock`
//!   on `<file>-lock`); the others wait for the busy timeout;
//! - a reader sees the last committed state and waits for nobody. What
//!   another process committed (a hot restart's two daemons, the command
//!   line) is read when the next statement runs: the file has grown, or is
//!   another one.

#[cfg(not(feature = "store-sqlite"))]
pub mod params;

mod exec;
mod file;
mod map;
mod parse;
mod table;
#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "store-sqlite"))]
mod against_sqlite;
pub(crate) mod value;

use std::cell::OnceCell;
use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};

use self::exec::{Run, Work};
use self::file::Image;
use self::parse::{Parsed, Stmt};
use self::table::{Catalog, Table};
use self::value::Cell;
use crate::sql::{errstr, ErrDbClosed, ErrTxDone, ExecResult, GoRow, RuleStore, SqliteError, ToSql, SQLITE_BUSY};

/// Opens the store at `path`, which is made when it is not there, readable
/// by its owner only.
pub fn init(path: &str) -> Result<Db> {
    crate::db::secure_database_files(path, &["-lock"], true)?;
    let db = Db::open(path);
    db.tables(false)?;
    Ok(db)
}

/// `SQLITE_READONLY`, `SQLITE_IOERR`, `SQLITE_CANTOPEN`, `SQLITE_FULL`,
/// `SQLITE_NOTADB`.
const READ_ONLY: i32 = 8;
const IO_ERROR: i32 = 10;
const CANNOT_OPEN: i32 = 14;
const FULL: i32 = 13;
const NOT_A_DATABASE: i32 = 26;

/// How long a writer waits for another one (`PRAGMA busy_timeout` of the
/// DSN `init_db` uses).
const BUSY_TIMEOUT: Duration = Duration::from_millis(crate::db::DB_BUSY_TIMEOUT_MILLIS as u64);

/// Statements kept ready to run.
const STATEMENTS: usize = 256;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn catalog() -> Result<&'static Catalog> {
    static CATALOG: OnceLock<std::result::Result<Catalog, String>> = OnceLock::new();
    CATALOG.get_or_init(|| Catalog::declared().map_err(|err| format!("{err:#}"))).as_ref().map_err(|err| anyhow!("{err}"))
}

/// Which file a path leads to now, how long it is and when it was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    file: (u64, u64),
    length: u64,
    written: Option<std::time::SystemTime>,
}

impl Stamp {
    #[cfg(unix)]
    fn of(path: &Path) -> std::io::Result<Stamp> {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).map(|info| Stamp { file: (info.dev(), info.ino()), length: info.len(), written: info.modified().ok() })
    }

    // No file number to be had: the header tells one snapshot from another
    // well enough for the tests that run here.
    #[cfg(not(unix))]
    fn of(path: &Path) -> std::io::Result<Stamp> {
        use std::io::Read;
        let mut header = [0; 16];
        let mut file = File::open(path)?;
        let _ = file.read(&mut header)?;
        let info = file.metadata()?;
        Ok(Stamp { file: (0, u64::from_le_bytes(header[8..].try_into().unwrap_or_default())), length: info.len(), written: info.modified().ok() })
    }
}

impl Stamp {
    /// What has been seen of the file. A record that was not whole is read
    /// again next time: its writer may have been at it.
    fn read_to(self, end: u64) -> Stamp {
        Stamp { length: end, ..self }
    }
}

struct OpenFile {
    file: Arc<File>,
    stamp: Stamp,
    image: Image,
}

enum Committed {
    /// Nothing read yet; the next statement opens the file.
    Closed,
    /// `:memory:`.
    Memory(Image),
    File(OpenFile),
}

#[derive(Default)]
struct WriterState {
    /// A writer of this process is at work: its records are not news.
    busy: bool,
    lock: Option<File>,
}

struct Shared {
    /// None in memory.
    path: Option<PathBuf>,
    busy_timeout: Duration,
    committed: Mutex<Committed>,
    writer: Mutex<WriterState>,
    writer_done: Condvar,
    state: Mutex<State>,
    statements: Mutex<HashMap<String, Arc<Parsed>>>,
}

#[derive(Default)]
struct State {
    closed: bool,
    /// `PRAGMA query_only = ON`.
    read_only: bool,
}

/// A store: what `sqlite::Db` is over an SQLite file.
#[derive(Clone)]
pub struct Db {
    shared: Arc<Shared>,
}

impl fmt::Debug for Db {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Db").field("path", &self.shared.path).finish()
    }
}

fn io_error(code: i32, what: &str, path: &Path, err: &std::io::Error) -> anyhow::Error {
    let code = if err.kind() == std::io::ErrorKind::StorageFull { FULL } else { code };
    SqliteError::new(code, &format!("{what} {}: {err}", path.display())).into()
}

/// The writer's turn, given back when dropped.
struct Turn {
    shared: Arc<Shared>,
}

impl Drop for Turn {
    fn drop(&mut self) {
        let mut writer = lock(&self.shared.writer);
        if let Some(file) = &writer.lock {
            let _ = file.unlock();
        }
        writer.busy = false;
        drop(writer);
        self.shared.writer_done.notify_one();
    }
}

impl Db {
    /// Nothing is opened until first use. The options of an SQLite DSN
    /// (`?...`) have no meaning here but for the busy timeout.
    pub fn open(dsn: &str) -> Db {
        let memory = dsn == ":memory:" || dsn.starts_with(":memory:?") || dsn.starts_with("file::memory:");
        let (path, options) = dsn.split_once('?').filter(|(path, _)| !path.is_empty()).unwrap_or((dsn, ""));
        let path = path.strip_prefix("file:").unwrap_or(path);
        let busy_timeout = options
            .split('&')
            .find_map(|option| option.strip_prefix("_pragma=busy_timeout(")?.strip_suffix(')')?.parse().ok())
            .map_or(BUSY_TIMEOUT, Duration::from_millis);
        Db {
            shared: Arc::new(Shared {
                path: (!memory).then(|| PathBuf::from(path)),
                busy_timeout,
                committed: Mutex::new(Committed::Closed),
                writer: Mutex::default(),
                writer_done: Condvar::new(),
                state: Mutex::default(),
                statements: Mutex::default(),
            }),
        }
    }

    /// The identity of this store, shared by its clones (map keys per
    /// database handle).
    pub fn pool_id(&self) -> usize {
        Arc::as_ptr(&self.shared) as usize
    }

    /// There are no connections to count.
    pub fn set_max_open_conns(&self, _n: i64) {}

    /// There are no connections to count.
    pub fn set_max_idle_conns(&self, _n: i64) {}

    pub fn begin(&self) -> Result<Tx> {
        let turn = self.turn()?;
        let tables = self.tables(true)?;
        Ok(Tx { db: self.clone(), open: Mutex::new(Some((turn, Work::new(tables)))) })
    }

    /// Later calls fail with "sql: database is closed".
    pub fn close(&self) -> Result<()> {
        lock(&self.shared.state).closed = true;
        *lock(&self.shared.committed) = Committed::Closed;
        Ok(())
    }

    fn open_state(&self) -> Result<bool> {
        let state = lock(&self.shared.state);
        if state.closed {
            return Err(ErrDbClosed.into());
        }
        Ok(state.read_only)
    }

    /// Waits for the writer's turn, in this process and among all.
    fn turn(&self) -> Result<Turn> {
        self.open_state()?;
        let shared = &self.shared;
        let until = Instant::now() + shared.busy_timeout;
        let busy = || anyhow::Error::from(SqliteError::new(SQLITE_BUSY, errstr(SQLITE_BUSY)));
        let mut writer = lock(&shared.writer);
        while writer.busy {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(busy());
            }
            writer = shared.writer_done.wait_timeout(writer, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        let Some(path) = &shared.path else {
            writer.busy = true;
            return Ok(Turn { shared: shared.clone() });
        };
        if writer.lock.is_none() {
            let path = file::beside(path, "-lock");
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create(true).truncate(false);
            file::private(&mut options);
            writer.lock = Some(options.open(&path).map_err(|err| io_error(CANNOT_OPEN, "open", &path, &err))?);
        }
        let mut pause = Duration::from_millis(1);
        loop {
            match writer.lock.as_ref().map(File::try_lock) {
                Some(Err(std::fs::TryLockError::WouldBlock)) => {}
                Some(Err(std::fs::TryLockError::Error(err))) => return Err(io_error(IO_ERROR, "lock", path, &err)),
                _ => break,
            }
            if Instant::now() >= until {
                return Err(busy());
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(50));
        }
        writer.busy = true;
        Ok(Turn { shared: shared.clone() })
    }

    /// The committed tables, with what other processes added.
    fn tables(&self, writer: bool) -> Result<Vec<Arc<Table>>> {
        let catalog = catalog()?;
        // While a writer of this process is at work nobody else writes, and
        // what the file has more of is its own, unfinished record.
        let settled = !writer && lock(&self.shared.writer).busy;
        let mut committed = lock(&self.shared.committed);
        let Some(path) = &self.shared.path else {
            if matches!(*committed, Committed::Closed) {
                *committed = Committed::Memory(Image::empty(catalog));
            }
            let Committed::Memory(image) = &*committed else { return Err(ErrDbClosed.into()) };
            return Ok(image.tables.clone());
        };
        if let Committed::File(open) = &mut *committed {
            let news = if settled { None } else { Stamp::of(path).ok().filter(|now| *now != open.stamp) };
            match news {
                // An unchanged file, or one that was taken away: the open
                // one stays, as an SQLite connection's does.
                None => return Ok(open.image.tables.clone()),
                Some(now) if now.file == open.stamp.file && open.image.end > 0 && now.length >= open.image.end => {
                    open.image.read_on(&open.file, catalog).map_err(|err| damaged(path, &err))?;
                    open.stamp = now.read_to(open.image.end);
                    return Ok(open.image.tables.clone());
                }
                Some(_) => {}
            }
        }
        let open = open_file(path, catalog)?;
        let tables = open.image.tables.clone();
        *committed = Committed::File(open);
        Ok(tables)
    }

    /// Puts a transaction in the file and makes it the committed state. The
    /// caller has the writer's turn.
    fn commit(&self, work: Work) -> Result<()> {
        if work.touched.is_empty() {
            return Ok(());
        }
        let Some(path) = &self.shared.path else {
            if let Committed::Memory(image) = &mut *lock(&self.shared.committed) {
                image.tables = work.tables;
            }
            return Ok(());
        };
        let (file, mut image) = match &*lock(&self.shared.committed) {
            Committed::File(open) => (open.file.clone(), open.image.clone()),
            _ => return Err(ErrDbClosed.into()),
        };
        let record = image.record(work.tables, work.touched);
        let end = image.end;
        let written = (|| {
            let mut out = &*file;
            if end == 0 {
                out.seek(SeekFrom::Start(0))?;
                out.write_all(&file::header(file::EMPTY_FILE))?;
                image.end = file::EMPTY_FILE;
            }
            // What a crash left behind the last whole record.
            let behind = out.metadata()?.len().saturating_sub(image.end);
            if behind > 0 {
                crate::goshim::log_printf(&format!("store: {}: dropped {behind} bytes of a record that is not whole", path.display()));
                out.set_len(image.end)?;
            }
            out.seek(SeekFrom::Start(image.end))?;
            out.write_all(&record)?;
            out.sync_data()
        })();
        if let Err(err) = written {
            let _ = file.set_len(end);
            return Err(io_error(IO_ERROR, "write", path, &err));
        }
        image.end += record.len() as u64;
        let mut open = OpenFile { file, stamp: Stamp { file: (0, 0), length: 0, written: None }, image };
        if open.image.outgrown() {
            // The transaction is in the file either way.
            match write_whole(path, &open.image) {
                Ok((file, image)) => open = OpenFile { file: Arc::new(file), image, ..open },
                Err(err) => crate::goshim::log_printf(&format!("store: write {} whole: {err:#}", path.display())),
            }
        }
        open.stamp = Stamp::of(path).unwrap_or(open.stamp);
        *lock(&self.shared.committed) = Committed::File(open);
        Ok(())
    }

    fn prepare(&self, query: &str) -> Result<Arc<Parsed>> {
        if let Some(parsed) = lock(&self.shared.statements).get(query) {
            return Ok(parsed.clone());
        }
        let parsed = Arc::new(parse::parse(query, catalog()?)?);
        let mut statements = lock(&self.shared.statements);
        if statements.len() >= STATEMENTS {
            statements.clear();
        }
        statements.insert(query.to_string(), parsed.clone());
        Ok(parsed)
    }

    /// A statement that is not about rows.
    fn special(&self, stmt: &Stmt, params: &[Cell]) -> Result<Rows> {
        let text = |names: &[&str], cells: Vec<Cell>| Rows { names: names.iter().map(|name| name.to_string()).collect(), rows: vec![cells] };
        match stmt {
            Stmt::Pragma { name, value } => Ok(match name.as_str() {
                "database_list" => {
                    let path = self.shared.path.as_ref().map(|path| std::path::absolute(path).unwrap_or_else(|_| path.clone()));
                    let path = path.map(|path| path.to_string_lossy().into_owned()).unwrap_or_default();
                    text(&["seq", "name", "file"], vec![Cell::Int(0), Cell::text("main"), Cell::text(&path)])
                }
                "query_only" if !value.is_empty() => {
                    lock(&self.shared.state).read_only = matches!(value.to_ascii_lowercase().as_str(), "on" | "1" | "true" | "yes");
                    Rows::default()
                }
                // Reading the file checks all of it.
                "quick_check" | "integrity_check" => {
                    if let Some(path) = &self.shared.path {
                        // With the writer's turn, so that no record is half
                        // written.
                        let _turn = self.turn()?;
                        let checked = open_file(path, catalog()?).and_then(|open| match open.file.metadata()?.len() {
                            length if length > open.image.end => Err(anyhow!("the record at byte {} is not whole", open.image.end)),
                            _ => Ok(()),
                        });
                        if let Err(err) = checked {
                            return Ok(text(&[name], vec![Cell::text(&format!("{err:#}"))]));
                        }
                    }
                    text(&[name], vec![Cell::text("ok")])
                }
                "journal_mode" => text(&["journal_mode"], vec![Cell::text("append")]),
                // SQLite, too, takes a pragma it does not know for nothing.
                _ => Rows::default(),
            }),
            Stmt::VacuumInto(to) => {
                let tables = self.tables(false)?;
                let now = OnceCell::new();
                let to = exec::eval(to, &Run::new(catalog()?, &tables, params, &now).env())?;
                let to = PathBuf::from(String::from_utf8_lossy(&to.to_text()).into_owned());
                if std::fs::metadata(&to).is_ok_and(|info| info.len() > 0) {
                    return Err(SqliteError::new(1, "output file already exists").into());
                }
                let mut image = Image::empty(catalog()?);
                image.tables = tables;
                let mut out = file::create_private(&to).map_err(|err| io_error(CANNOT_OPEN, "create", &to, &err))?;
                image.write_snapshot(&mut out).and_then(|_| Ok(out.sync_all()?)).map_err(|err| anyhow!("write {}: {err:#}", to.display()))?;
                Ok(Rows::default())
            }
            _ => Ok(Rows::default()),
        }
    }
}

#[derive(Default)]
struct Rows {
    names: Vec<String>,
    rows: Vec<Vec<Cell>>,
}

fn damaged(path: &Path, err: &anyhow::Error) -> anyhow::Error {
    SqliteError::new(NOT_A_DATABASE, &format!("{}: {err:#}", path.display())).into()
}

fn open_file(path: &Path, catalog: &Catalog) -> Result<OpenFile> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    file::private(&mut options);
    // A file this process may only read is still a store to read.
    let file = match options.open(path) {
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => File::open(path),
        other => other,
    };
    let file = file.map_err(|err| io_error(CANNOT_OPEN, "open", path, &err))?;
    let stamp = Stamp::of(path).map_err(|err| io_error(CANNOT_OPEN, "open", path, &err))?;
    let image = Image::load(&file, catalog).map_err(|err| damaged(path, &err))?;
    Ok(OpenFile { file: Arc::new(file), stamp: stamp.read_to(image.end), image })
}

/// Writes a store whole next to its file and puts it in the file's place.
fn write_whole(path: &Path, image: &Image) -> Result<(File, Image)> {
    let new = file::beside(path, "-new");
    let mut out = file::create_private(&new)?;
    let image = image.write_snapshot(&mut out)?;
    out.sync_all()?;
    std::fs::rename(&new, path)?;
    #[cfg(unix)]
    if let Ok(dir) = File::open(path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(Path::new("."))) {
        let _ = dir.sync_all();
    }
    Ok((out, image))
}

fn bind(parsed: &Parsed, args: &[&dyn ToSql]) -> Result<Vec<Cell>> {
    if args.len() != parsed.params {
        return Err(anyhow!("Wrong number of parameters passed to query. Got {}, needed {}", args.len(), parsed.params));
    }
    args.iter().map(|arg| Ok(Cell::from_param(&arg.to_sql()?))).collect()
}

fn run_query(tables: &[Arc<Table>], stmt: &Stmt, params: &[Cell]) -> Result<Rows> {
    let Stmt::Select(select) = stmt else { return Ok(Rows::default()) };
    let now = OnceCell::new();
    let rows = exec::run_select(select, &Run::new(catalog()?, tables, params, &now))?;
    Ok(Rows { names: select.names.clone(), rows })
}

fn give(rows: &Rows, each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>) -> Result<()> {
    for row in &rows.rows {
        if !each(&GoRow::cells(&rows.names, row))? {
            break;
        }
    }
    Ok(())
}

fn writes(stmt: &Stmt) -> bool {
    matches!(stmt, Stmt::Insert { .. } | Stmt::Update { .. } | Stmt::Delete { .. })
}

impl RuleStore for Db {
    fn exec(&self, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult> {
        let read_only = self.open_state()?;
        let parsed = self.prepare(query)?;
        let params = bind(&parsed, args)?;
        if !writes(&parsed.stmt) {
            self.special(&parsed.stmt, &params)?;
            return Ok(ExecResult::default());
        }
        if read_only {
            return Err(SqliteError::new(READ_ONLY, errstr(READ_ONLY)).into());
        }
        let _turn = self.turn()?;
        let mut work = Work::new(self.tables(true)?);
        let result = work.execute(&parsed.stmt, catalog()?, &params)?;
        self.commit(work)?;
        Ok(result)
    }

    fn query(&self, query: &str, args: &[&dyn ToSql], each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>) -> Result<()> {
        self.open_state()?;
        let parsed = self.prepare(query)?;
        let params = bind(&parsed, args)?;
        let rows = match &parsed.stmt {
            Stmt::Select(_) => run_query(&self.tables(false)?, &parsed.stmt, &params)?,
            stmt if writes(stmt) => {
                self.exec(query, args)?;
                Rows::default()
            }
            stmt => self.special(stmt, &params)?,
        };
        // Nothing is locked while the caller looks at the rows.
        give(&rows, each)
    }
}

/// A transaction. Dropping it without `commit` takes it back.
pub struct Tx {
    db: Db,
    open: Mutex<Option<(Turn, Work)>>,
}

impl fmt::Debug for Tx {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tx").field("done", &lock(&self.open).is_none()).finish()
    }
}

impl Tx {
    pub fn commit(self) -> Result<()> {
        let (_turn, work) = lock(&self.open).take().ok_or(ErrTxDone)?;
        self.db.commit(work)
    }

    pub fn rollback(self) -> Result<()> {
        lock(&self.open).take().ok_or(ErrTxDone)?;
        Ok(())
    }
}

impl RuleStore for Tx {
    fn exec(&self, query: &str, args: &[&dyn ToSql]) -> Result<ExecResult> {
        let parsed = self.db.prepare(query)?;
        let params = bind(&parsed, args)?;
        let mut open = lock(&self.open);
        let (_, work) = open.as_mut().ok_or(ErrTxDone)?;
        if !writes(&parsed.stmt) {
            return Ok(ExecResult::default());
        }
        if lock(&self.db.shared.state).read_only {
            return Err(SqliteError::new(READ_ONLY, errstr(READ_ONLY)).into());
        }
        work.execute(&parsed.stmt, catalog()?, &params)
    }

    fn query(&self, query: &str, args: &[&dyn ToSql], each: &mut dyn FnMut(&GoRow<'_>) -> Result<bool>) -> Result<()> {
        let parsed = self.db.prepare(query)?;
        let params = bind(&parsed, args)?;
        let rows = {
            let open = lock(&self.open);
            let (_, work) = open.as_ref().ok_or(ErrTxDone)?;
            match &parsed.stmt {
                Stmt::Select(_) => run_query(&work.tables, &parsed.stmt, &params)?,
                stmt => self.db.special(stmt, &params)?,
            }
        };
        give(&rows, each)
    }
}
