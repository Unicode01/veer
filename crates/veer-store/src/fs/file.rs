//! The file of a store: the rows as they were when it was last written
//! whole (the snapshot), then one record per transaction.
//!
//! ```text
//! "VEERFS1\n"  snapshot length u64  crc32 of both u32
//! record*      payload length u32   crc32 of the payload u32   payload
//! payload      operations: 1 table declaration, 2 row, 3 row gone, 4 last number
//! ```
//!
//! Integers in a payload are LEB128 (signed ones zigzag), the header's and
//! a record's are little-endian. A declaration gives a table's columns a
//! number; rows name that number, so a build that knows other columns finds
//! its own by name.
//!
//! A transaction is one record, written behind the last one and flushed
//! before it counts. A record that was cut off (power lost while it was
//! written) ends the file: the next writer takes it off. Damage inside the
//! snapshot is an error instead: what it held is not known to be old.
//! When the records outgrow the snapshot the store is written whole again,
//! next to the file, and put in its place.

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};

use super::table::{cell, unknown_column, Catalog, Row, Table, TableDef};
use super::value::Cell;

const MAGIC: &[u8; 8] = b"VEERFS1\n";
const HEADER: u64 = 20;
const RECORD_HEADER: u64 = 8;
/// A snapshot's records are about this big, so reading one back never takes
/// the whole file's size in memory.
const SNAPSHOT_RECORD: usize = 64 << 10;
/// Records behind the snapshot that are not worth writing it again for.
const JOURNAL_MIN: u64 = 256 << 10;
/// Many times what a build declares, of columns in a table and of tables it
/// does not know. A file with more is none of Veer's, and its rows could
/// take far more memory than it has bytes.
const COLUMNS_MAX: usize = 256;
const UNKNOWN_TABLES_MAX: usize = 256;

const OP_TABLE: u8 = 1;
const OP_ROW: u8 = 2;
const OP_GONE: u8 = 3;
const OP_LAST: u8 = 4;

// The kinds of a cell; the common short values are kinds of their own.
const NULL: u8 = 0;
const INT: u8 = 1;
const REAL: u8 = 2;
const TEXT: u8 = 3;
const BLOB: u8 = 4;
const ZERO: u8 = 5;
const ONE: u8 = 6;
const EMPTY: u8 = 7;

fn put_uint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn put_int(out: &mut Vec<u8>, v: i64) {
    put_uint(out, ((v << 1) ^ (v >> 63)) as u64);
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_uint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn put_cell(out: &mut Vec<u8>, cell: &Cell) {
    match cell {
        Cell::Null => out.push(NULL),
        Cell::Int(0) => out.push(ZERO),
        Cell::Int(1) => out.push(ONE),
        Cell::Int(v) => {
            out.push(INT);
            put_int(out, *v);
        }
        Cell::Real(v) => {
            out.push(REAL);
            out.extend_from_slice(&v.to_bits().to_le_bytes());
        }
        Cell::Text(b) if b.is_empty() => out.push(EMPTY),
        Cell::Text(b) => {
            out.push(TEXT);
            put_bytes(out, b);
        }
        Cell::Blob(b) => {
            out.push(BLOB);
            put_bytes(out, b);
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.0.len() {
            bail!("a record ends inside a value");
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn uint(&mut self) -> Result<u64> {
        let mut v = 0;
        for shift in (0..64).step_by(7) {
            let b = self.byte()?;
            v |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Ok(v);
            }
        }
        bail!("a number is too long")
    }

    fn int(&mut self) -> Result<i64> {
        let v = self.uint()?;
        Ok((v >> 1) as i64 ^ -((v & 1) as i64))
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.uint()?;
        self.take(usize::try_from(n)?)
    }

    fn name(&mut self) -> Result<String> {
        Ok(String::from_utf8(self.bytes()?.to_vec())?)
    }

    fn cell(&mut self) -> Result<Cell> {
        Ok(match self.byte()? {
            NULL => Cell::Null,
            ZERO => Cell::Int(0),
            ONE => Cell::Int(1),
            EMPTY => Cell::text(""),
            INT => Cell::Int(self.int()?),
            REAL => match f64::from_bits(u64::from_le_bytes(self.take(8)?.try_into()?)) {
                // As in SQLite: no value has a place in an order with this.
                v if v.is_nan() => Cell::Null,
                v => Cell::Real(v),
            },
            TEXT => Cell::text_bytes(self.bytes()?),
            BLOB => Cell::blob(self.bytes()?),
            kind => bail!("unknown value kind {kind}"),
        })
    }
}

/// What the tables' declarations in a file mean.
#[derive(Debug, Clone, Default)]
struct Layouts {
    /// By number: the table, and where each of the file's columns goes.
    numbers: Vec<(usize, Vec<usize>)>,
    /// The number a table's present columns have.
    current: HashMap<usize, usize>,
}

/// A store's file as one process sees it: how far it has been read, and
/// the tables that gives.
#[derive(Debug, Clone)]
pub struct Image {
    pub tables: Vec<Arc<Table>>,
    layouts: Layouts,
    /// The end of the last whole record.
    pub end: u64,
    snapshot: u64,
}

impl Image {
    /// No rows yet.
    pub fn empty(catalog: &Catalog) -> Image {
        Image { tables: catalog.tables.iter().map(|def| Arc::new(Table::new(def.clone()))).collect(), layouts: Layouts::default(), end: HEADER, snapshot: HEADER }
    }

    /// Reads a file from its start.
    pub fn load(file: &File, catalog: &Catalog) -> Result<Image> {
        let mut image = Image::empty(catalog);
        let mut header = [0; HEADER as usize];
        let mut reader = file;
        reader.seek(SeekFrom::Start(0))?;
        let got = read_up_to(&mut reader, &mut header)?;
        if header[..got].starts_with(b"SQLite format 3\0") {
            bail!("the file is an SQLite database; this build of Veer keeps its store in a file of its own (store-fs)");
        }
        // Nothing but the start of a header: a new file.
        let crc = crc32fast::hash(&header[..16]).to_le_bytes();
        if got < HEADER as usize && (header[..got.min(8)] == MAGIC[..got.min(8)]) {
            image.end = 0;
            return Ok(image);
        }
        if got < HEADER as usize || header[..8] != MAGIC[..] || header[16..] != crc {
            bail!("the file is not a Veer store");
        }
        image.snapshot = u64::from_le_bytes(header[8..16].try_into()?);
        image.read_on(file, catalog)?;
        if image.end < image.snapshot {
            bail!("the store is damaged: its rows end at byte {} of {}", image.end, image.snapshot);
        }
        Ok(image)
    }

    /// Reads the records behind the last one read. One that is not whole
    /// stays: it is cut off, or its writer is not done.
    pub fn read_on(&mut self, file: &File, catalog: &Catalog) -> Result<()> {
        let length = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        reader.seek(SeekFrom::Start(self.end))?;
        let mut payload = Vec::new();
        while self.end + RECORD_HEADER <= length {
            let mut header = [0; RECORD_HEADER as usize];
            reader.read_exact(&mut header)?;
            let size = u64::from(u32::from_le_bytes(header[..4].try_into()?));
            if size == 0 || self.end + RECORD_HEADER + size > length {
                break;
            }
            payload.resize(size as usize, 0);
            reader.read_exact(&mut payload)?;
            if crc32fast::hash(&payload).to_le_bytes() != header[4..] {
                break;
            }
            self.apply(&payload, catalog).with_context(|| format!("the store is damaged: record at byte {}", self.end))?;
            self.end += RECORD_HEADER + size;
        }
        Ok(())
    }

    fn apply(&mut self, payload: &[u8], catalog: &Catalog) -> Result<()> {
        let mut r = Reader(payload);
        while !r.0.is_empty() {
            let op = r.byte()?;
            if op == OP_TABLE {
                self.declare(&mut r, catalog)?;
                continue;
            }
            let number = usize::try_from(r.uint()?)?;
            let (table, columns) = self.layouts.numbers.get(number).ok_or_else(|| anyhow!("table {number} is not declared"))?;
            let table = Arc::make_mut(&mut self.tables[*table]);
            let id = r.int()?;
            match op {
                OP_ROW => {
                    let mut cells = vec![Cell::Null; columns.iter().max().map_or(0, |last| last + 1)];
                    for column in columns {
                        cells[*column] = r.cell()?;
                    }
                    table.set(id, Some(cells.into()))?;
                }
                OP_GONE => {
                    table.set(id, None)?;
                }
                OP_LAST => table.last = table.last.max(id),
                _ => bail!("unknown operation {op}"),
            }
        }
        Ok(())
    }

    fn declare(&mut self, r: &mut Reader<'_>, catalog: &Catalog) -> Result<()> {
        let number = usize::try_from(r.uint()?)?;
        if number != self.layouts.numbers.len() {
            bail!("table number {number} is out of turn");
        }
        let name = r.name()?;
        let count = r.uint()?;
        if count > COLUMNS_MAX as u64 {
            bail!("table {name:?} has {count} columns");
        }
        let names = (0..count).map(|_| r.name()).collect::<Result<Vec<_>>>()?;
        let table = match self.tables.iter().position(|table| table.def.name == name) {
            Some(table) => table,
            None if self.tables.len() >= catalog.tables.len() + UNKNOWN_TABLES_MAX => bail!("table {name:?} is one of too many"),
            None => {
                self.tables.push(Arc::new(Table::new(Arc::new(TableDef::unknown(&name, &names)))));
                self.tables.len() - 1
            }
        };
        debug_assert!(table >= catalog.tables.len() || catalog.tables[table].name == name);
        // Whoever declares a table again has all its columns, and more.
        if self.layouts.current.get(&table).is_some_and(|before| self.layouts.numbers[*before].1.len() >= names.len()) {
            bail!("table {name:?} is declared again without new columns");
        }
        let mut columns = Vec::with_capacity(names.len());
        for name in names {
            let def = &self.tables[table].def;
            columns.push(match def.columns.iter().position(|column| column.name == name) {
                Some(column) if columns.contains(&column) => bail!("column {name:?} is declared twice"),
                Some(column) => column,
                None if def.columns.len() >= COLUMNS_MAX => bail!("table {:?} has too many columns", def.name),
                // A newer build's: kept behind the declared ones.
                None => {
                    let mut def = (**def).clone();
                    def.columns.push(unknown_column(&name));
                    let column = def.columns.len() - 1;
                    Arc::make_mut(&mut self.tables[table]).def = Arc::new(def);
                    column
                }
            });
        }
        self.layouts.numbers.push((table, columns));
        self.layouts.current.insert(table, number);
        Ok(())
    }

    /// The number of a table whose rows are about to be written, declaring
    /// its columns if the file's last declaration has others.
    fn number(&mut self, table: usize, out: &mut Vec<u8>) -> usize {
        let def = &self.tables[table].def;
        if let Some(number) = self.layouts.current.get(&table) {
            let columns = &self.layouts.numbers[*number].1;
            if columns.len() == def.columns.len() {
                return *number;
            }
        }
        let number = self.layouts.numbers.len();
        out.push(OP_TABLE);
        put_uint(out, number as u64);
        put_bytes(out, def.name.as_bytes());
        put_uint(out, def.columns.len() as u64);
        for column in &def.columns {
            put_bytes(out, column.name.as_bytes());
        }
        self.layouts.numbers.push((table, (0..def.columns.len()).collect()));
        self.layouts.current.insert(table, number);
        number
    }

    fn put_row(&self, number: usize, id: i64, row: &Row, out: &mut Vec<u8>) {
        let (table, columns) = &self.layouts.numbers[number];
        out.push(OP_ROW);
        put_uint(out, number as u64);
        put_int(out, id);
        for column in columns {
            put_cell(out, &cell(&self.tables[*table].def, row, *column));
        }
    }

    /// The record of a transaction: what `touched` rows are now. Takes the
    /// tables over.
    pub fn record(&mut self, tables: Vec<Arc<Table>>, touched: impl IntoIterator<Item = (usize, i64)>) -> Vec<u8> {
        self.tables = tables;
        let mut out = vec![0; RECORD_HEADER as usize];
        for (table, id) in touched {
            let number = self.number(table, &mut out);
            match self.tables[table].rows.get(&id).cloned() {
                Some(row) => self.put_row(number, id, &row, &mut out),
                None => {
                    // The number was given even if the row is gone again.
                    if id == self.tables[table].last {
                        out.push(OP_LAST);
                        put_uint(&mut out, number as u64);
                        put_int(&mut out, id);
                    }
                    out.push(OP_GONE);
                    put_uint(&mut out, number as u64);
                    put_int(&mut out, id);
                }
            }
        }
        seal(&mut out);
        out
    }

    /// Whether the records have outgrown the snapshot.
    pub fn outgrown(&self) -> bool {
        self.end - self.snapshot > self.snapshot.max(JOURNAL_MIN)
    }

    /// Writes the tables whole into `out`, and the header in front.
    pub fn write_snapshot(&self, out: &mut File) -> Result<Image> {
        let mut image = Image { tables: self.tables.clone(), layouts: Layouts::default(), end: HEADER, snapshot: 0 };
        out.seek(SeekFrom::Start(HEADER))?;
        let mut record = vec![0; RECORD_HEADER as usize];
        let mut flush = |record: &mut Vec<u8>, end: &mut u64| -> Result<()> {
            if record.len() > RECORD_HEADER as usize {
                seal(record);
                out.write_all(record)?;
                *end += record.len() as u64;
                record.truncate(RECORD_HEADER as usize);
            }
            Ok(())
        };
        for table in 0..image.tables.len() {
            let data = image.tables[table].clone();
            if data.rows.is_empty() && data.last == 0 {
                continue;
            }
            let number = image.number(table, &mut record);
            for (id, row) in data.rows.iter() {
                image.put_row(number, *id, row, &mut record);
                if record.len() >= SNAPSHOT_RECORD {
                    flush(&mut record, &mut image.end)?;
                }
            }
            if data.rows.last().is_none_or(|(id, _)| *id < data.last) {
                record.push(OP_LAST);
                put_uint(&mut record, number as u64);
                put_int(&mut record, data.last);
            }
        }
        flush(&mut record, &mut image.end)?;
        image.snapshot = image.end;
        out.seek(SeekFrom::Start(0))?;
        out.write_all(&header(image.snapshot))?;
        Ok(image)
    }
}

/// The header of a file whose snapshot ends at `snapshot`.
pub fn header(snapshot: u64) -> [u8; HEADER as usize] {
    let mut out = [0; HEADER as usize];
    out[..8].copy_from_slice(MAGIC);
    out[8..16].copy_from_slice(&snapshot.to_le_bytes());
    let crc = crc32fast::hash(&out[..16]);
    out[16..].copy_from_slice(&crc.to_le_bytes());
    out
}

pub const EMPTY_FILE: u64 = HEADER;

fn seal(record: &mut [u8]) {
    let payload = &record[RECORD_HEADER as usize..];
    let (size, crc) = (payload.len() as u32, crc32fast::hash(payload));
    record[..4].copy_from_slice(&size.to_le_bytes());
    record[4..8].copy_from_slice(&crc.to_le_bytes());
}

fn read_up_to(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut got = 0;
    while got < buf.len() {
        match reader.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(got)
}

/// A new file only its owner can read, in place of one a crash left.
pub fn create_private(path: &Path) -> std::io::Result<File> {
    match std::fs::remove_file(path) {
        Err(err) if err.kind() != std::io::ErrorKind::NotFound => return Err(err),
        _ => {}
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true).create_new(true);
    private(&mut options);
    options.open(path)
}

pub fn private(options: &mut std::fs::OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = options;
}

pub fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}
