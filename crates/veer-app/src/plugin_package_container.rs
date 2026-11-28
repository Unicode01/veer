//! Port of internal/app/plugin_package_container.go: the signed package
//! container, a ZIP of exactly two stored entries (`package.tar.gz` and
//! `signature.json`) with no extras or comments. The writer lays the file
//! out as Go's archive/zip does (local headers with a data descriptor,
//! mode 0644 from a Unix creator, no timestamps), so both produce the same
//! bytes for the same archive and signature; the reader checks the end
//! record, the central directory, each local header and the CRC-32 the way
//! Go's reader does before the container is trusted.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::json::{self, Decoder, EmptyStruct};
use veer_gocompat::time::{GoTime, RFC3339_NANO};

pub use crate::model::PluginPackageSignatureFile;

pub const PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME: &str = "package.tar.gz";
pub const PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME: &str = "signature.json";
pub const PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION: i64 = 2;
pub const PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES: i64 = 16 << 10;
pub use crate::plugin_package_types::PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES;
pub const PLUGIN_PACKAGE_MAX_CONTAINER_BYTES: i64 = PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES + PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES + (4 << 10);
pub const PLUGIN_PACKAGE_MAX_ZIP_OVERHEAD_BYTES: i64 = 4 << 10;

const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const END_SIGNATURE: u32 = 0x0605_4b50;
const DESCRIPTOR_SIGNATURE: u32 = 0x0807_4b50;
const METHOD_STORE: u16 = 0;
/// Go's `zipVersion20` and `creatorUnix << 8 | zipVersion20`.
const READER_VERSION: u16 = 20;
const CREATOR_VERSION: u16 = (3 << 8) | 20;
/// `(0o644 | S_IFREG) << 16`, what Go's `SetMode(0o644)` stores.
const EXTERNAL_ATTRS: u32 = (0o100644u32) << 16;

pub use crate::plugin_package_types::PluginPackageSignature;

fn path_error(op: &str, path: &str, err: io::Error) -> anyhow::Error {
    anyhow::Error::new(veer_gocompat::os::PathError::new(op, path, err))
}

fn le16(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

fn le32(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}

/// Go `isPluginPackageContainer`: whether the file starts with `PK`.
pub fn is_plugin_package_container(path: &str) -> Result<bool> {
    let mut file = File::open(path).map_err(|err| path_error("open", path, err))?;
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).map_err(|err| anyhow!("read plugin package header: {}", if err.kind() == io::ErrorKind::UnexpectedEof { "unexpected EOF".to_string() } else { err.to_string() }))?;
    Ok(magic == *b"PK")
}

/// One stored entry as Go's writer lays it out.
struct WrittenEntry {
    name: String,
    crc: u32,
    size: u32,
    offset: u32,
}

/// Go's `zip.Writer` for stored entries: local header (data descriptor
/// flag, no sizes), data, descriptor; then the central directory and the
/// end record.
pub struct StoredZipWriter<W: Write> {
    out: W,
    written: u64,
    entries: Vec<WrittenEntry>,
}

impl<W: Write> StoredZipWriter<W> {
    pub fn new(out: W) -> StoredZipWriter<W> {
        StoredZipWriter { out, written: 0, entries: Vec::new() }
    }

    fn put(&mut self, data: &[u8]) -> io::Result<()> {
        self.out.write_all(data)?;
        self.written += data.len() as u64;
        Ok(())
    }

    /// One stored entry from `reader` (its bytes and crc counted as they go).
    pub fn add(&mut self, name: &str, reader: &mut dyn Read) -> io::Result<(u64, [u8; 32])> {
        let offset = self.written as u32;
        let mut header = Vec::with_capacity(30 + name.len());
        header.extend_from_slice(&LOCAL_SIGNATURE.to_le_bytes());
        header.extend_from_slice(&READER_VERSION.to_le_bytes());
        header.extend_from_slice(&0x8u16.to_le_bytes());
        header.extend_from_slice(&METHOD_STORE.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes()); // time
        header.extend_from_slice(&0u16.to_le_bytes()); // date
        header.extend_from_slice(&[0u8; 12]); // crc and sizes in the descriptor
        header.extend_from_slice(&(name.len() as u16).to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(name.as_bytes());
        self.put(&header)?;
        let mut crc = crc32fast::Hasher::new();
        let mut sha = Sha256::new();
        let mut size: u64 = 0;
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            };
            crc.update(&buf[..n]);
            sha.update(&buf[..n]);
            self.put(&buf[..n])?;
            size += n as u64;
        }
        let crc = crc.finalize();
        let mut descriptor = Vec::with_capacity(16);
        descriptor.extend_from_slice(&DESCRIPTOR_SIGNATURE.to_le_bytes());
        descriptor.extend_from_slice(&crc.to_le_bytes());
        descriptor.extend_from_slice(&(size as u32).to_le_bytes());
        descriptor.extend_from_slice(&(size as u32).to_le_bytes());
        self.put(&descriptor)?;
        self.entries.push(WrittenEntry { name: name.to_string(), crc, size: size as u32, offset });
        Ok((size, sha.finalize().into()))
    }

    /// Go `Close`: the central directory and the end record.
    pub fn finish(mut self) -> io::Result<W> {
        let start = self.written as u32;
        let entries = std::mem::take(&mut self.entries);
        for entry in &entries {
            let mut record = Vec::with_capacity(46 + entry.name.len());
            record.extend_from_slice(&CENTRAL_SIGNATURE.to_le_bytes());
            record.extend_from_slice(&CREATOR_VERSION.to_le_bytes());
            record.extend_from_slice(&READER_VERSION.to_le_bytes());
            record.extend_from_slice(&0x8u16.to_le_bytes());
            record.extend_from_slice(&METHOD_STORE.to_le_bytes());
            record.extend_from_slice(&0u16.to_le_bytes());
            record.extend_from_slice(&0u16.to_le_bytes());
            record.extend_from_slice(&entry.crc.to_le_bytes());
            record.extend_from_slice(&entry.size.to_le_bytes());
            record.extend_from_slice(&entry.size.to_le_bytes());
            record.extend_from_slice(&(entry.name.len() as u16).to_le_bytes());
            record.extend_from_slice(&0u16.to_le_bytes()); // extra
            record.extend_from_slice(&0u16.to_le_bytes()); // comment
            record.extend_from_slice(&0u16.to_le_bytes()); // disk
            record.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            record.extend_from_slice(&EXTERNAL_ATTRS.to_le_bytes());
            record.extend_from_slice(&entry.offset.to_le_bytes());
            record.extend_from_slice(entry.name.as_bytes());
            self.put(&record)?;
        }
        let size = self.written as u32 - start;
        let mut end = Vec::with_capacity(22);
        end.extend_from_slice(&END_SIGNATURE.to_le_bytes());
        end.extend_from_slice(&0u16.to_le_bytes());
        end.extend_from_slice(&0u16.to_le_bytes());
        end.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        end.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        end.extend_from_slice(&size.to_le_bytes());
        end.extend_from_slice(&start.to_le_bytes());
        end.extend_from_slice(&0u16.to_le_bytes());
        self.put(&end)?;
        Ok(self.out)
    }
}

/// Go `writePluginPackageContainer`: the signed container for `archive_path`
/// written atomically at `output_path` (an existing regular file only with
/// `force`); its size.
pub fn write_plugin_package_container(archive_path: &str, output_path: &str, signature: &PluginPackageSignatureFile, force: bool) -> Result<i64> {
    let (abs_archive, _, archive_info) = pending::read_plugin_cli_regular_file(archive_path, PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES)?;
    let abs_output = crate::plugin_control_runtime::pending::filepath_abs(output_path)?;
    if abs_archive == abs_output {
        return Err(anyhow!("signed plugin package output must differ from its input archive"));
    }
    validate_plugin_package_signature_file(signature)?;
    let dir = std::path::Path::new(&abs_output).parent().map(|dir| dir.to_string_lossy().into_owned()).unwrap_or_default();
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o750);
    }
    builder.create(&dir).map_err(|err| path_error("mkdir", &dir, err))?;
    let temp_path = crate::plugin_control_process::platform::create_temp_file(&dir, ".veer-plugin-signed-")?;
    let result = (|| -> Result<i64> {
        let temp = std::fs::OpenOptions::new().write(true).open(&temp_path)?;
        let mut zip = StoredZipWriter::new(io::BufWriter::new(temp));
        let archive = File::open(&abs_archive).map_err(|err| path_error("open", &abs_archive, err))?;
        let mut limited = archive.take(archive_info.len() + 1);
        let (written, digest) = zip.add(PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME, &mut limited)?;
        let digest: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if written != archive_info.len() || digest != signature.archive_sha256 {
            return Err(anyhow!("plugin package archive changed while signing"));
        }
        let mut signature_data = json::marshal_indent(signature, "", "  ")?;
        signature_data.push(b'\n');
        if signature_data.len() as i64 > PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES {
            return Err(anyhow!("plugin package signature metadata exceeds {PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES} bytes"));
        }
        zip.add(PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME, &mut &signature_data[..])?;
        let file = zip.finish()?.into_inner().map_err(|err| err.into_error())?;
        file.sync_all()?;
        drop(file);
        let size = std::fs::metadata(&temp_path)?.len() as i64;
        if size <= 0 || size > PLUGIN_PACKAGE_MAX_CONTAINER_BYTES {
            return Err(anyhow!("signed plugin package exceeds {PLUGIN_PACKAGE_MAX_CONTAINER_BYTES} bytes"));
        }
        match std::fs::symlink_metadata(&abs_output) {
            Ok(existing) => {
                if !force || existing.file_type().is_symlink() || !existing.is_file() {
                    return Err(anyhow!("signed plugin package output already exists"));
                }
                std::fs::remove_file(&abs_output).map_err(|err| path_error("remove", &abs_output, err))?;
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(path_error("lstat", &abs_output, err)),
        }
        std::fs::rename(&temp_path, &abs_output)?;
        Ok(size)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp_path);
    }
    result
}

/// An entry of the central directory (what Go's reader exposes).
#[derive(Debug, Clone)]
struct CentralEntry {
    name: String,
    flags: u16,
    method: u16,
    crc: u32,
    compressed: u64,
    uncompressed: u64,
    extra_len: usize,
    comment_len: usize,
    creator: u16,
    external: u32,
    offset: u64,
}

impl CentralEntry {
    /// Go `FileHeader.Mode()`: from Unix or FAT/NTFS attributes.
    fn is_regular(&self) -> bool {
        if self.name.ends_with('/') {
            return false;
        }
        match self.creator >> 8 {
            3 | 19 => {
                let mode = self.external >> 16;
                mode & 0o170000 == 0o100000 || mode & 0o170000 == 0
            }
            0 | 11 | 14 => self.external & 0x10 == 0,
            _ => true,
        }
    }
}

/// Go `validatePluginPackageZIPDirectory`: the end record declares two
/// entries on one disk without a comment, and the directory ends where
/// the record starts.
fn validate_plugin_package_zip_directory(file: &mut File, size: i64) -> Result<(u64, u64)> {
    const END_RECORD_BYTES: i64 = 22;
    if size < END_RECORD_BYTES {
        return Err(anyhow!("signed plugin package ZIP directory is invalid"));
    }
    let mut record = [0u8; END_RECORD_BYTES as usize];
    file.seek(SeekFrom::Start((size - END_RECORD_BYTES) as u64)).and_then(|_| file.read_exact(&mut record)).map_err(|err| anyhow!("read signed plugin package ZIP directory: {err}"))?;
    if le32(&record, 0) != END_SIGNATURE || le16(&record, 4) != 0 || le16(&record, 6) != 0 || le16(&record, 8) != 2 || le16(&record, 10) != 2 || le16(&record, 20) != 0 {
        return Err(anyhow!("signed plugin package ZIP directory must declare exactly two entries without comments or multiple disks"));
    }
    let directory_bytes = i64::from(le32(&record, 12));
    let directory_offset = i64::from(le32(&record, 16));
    if directory_bytes <= 0 || directory_bytes > PLUGIN_PACKAGE_MAX_ZIP_OVERHEAD_BYTES || directory_offset < 0 || directory_offset + directory_bytes != size - END_RECORD_BYTES {
        return Err(anyhow!("signed plugin package ZIP directory bounds are invalid"));
    }
    Ok((directory_offset as u64, directory_bytes as u64))
}

/// Go `zip.NewReader`'s directory read (the records Go's reader keeps).
fn read_central_directory(file: &mut File, offset: u64, bytes: u64) -> Result<Vec<CentralEntry>> {
    let invalid = || anyhow!("open signed plugin package: zip: not a valid zip file");
    let mut data = vec![0u8; bytes as usize];
    file.seek(SeekFrom::Start(offset)).and_then(|_| file.read_exact(&mut data)).map_err(|_| invalid())?;
    let mut entries = Vec::new();
    let mut at = 0usize;
    while at < data.len() {
        if data.len() - at < 46 || le32(&data, at) != CENTRAL_SIGNATURE {
            return Err(invalid());
        }
        let name_len = le16(&data, at + 28) as usize;
        let extra_len = le16(&data, at + 30) as usize;
        let comment_len = le16(&data, at + 32) as usize;
        let end = at + 46 + name_len + extra_len + comment_len;
        if end > data.len() {
            return Err(invalid());
        }
        entries.push(CentralEntry {
            name: String::from_utf8_lossy(&data[at + 46..at + 46 + name_len]).into_owned(),
            flags: le16(&data, at + 8),
            method: le16(&data, at + 10),
            crc: le32(&data, at + 16),
            compressed: u64::from(le32(&data, at + 20)),
            uncompressed: u64::from(le32(&data, at + 24)),
            extra_len,
            comment_len,
            creator: le16(&data, at + 4),
            external: le32(&data, at + 38),
            offset: u64::from(le32(&data, at + 42)),
        });
        at = end;
    }
    Ok(entries)
}

/// The data offset of an entry (Go's `findBodyOffset`).
fn entry_body_offset(file: &mut File, entry: &CentralEntry) -> io::Result<u64> {
    let mut header = [0u8; 30];
    file.seek(SeekFrom::Start(entry.offset))?;
    file.read_exact(&mut header)?;
    if le32(&header, 0) != LOCAL_SIGNATURE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "zip: not a valid zip file"));
    }
    Ok(entry.offset + 30 + u64::from(le16(&header, 26)) + u64::from(le16(&header, 28)))
}

/// Go's checksum reader: the entry's bytes, its CRC-32 and size checked
/// at the end (and against the data descriptor when there is one).
fn read_entry(file: &mut File, entry: &CentralEntry, out: &mut dyn Write, limit: u64) -> Result<u64> {
    let body = entry_body_offset(file, entry)?;
    file.seek(SeekFrom::Start(body))?;
    let mut crc = crc32fast::Hasher::new();
    let mut remaining = entry.compressed.min(limit + 1);
    let mut written = 0u64;
    let mut buf = vec![0u8; 64 << 10];
    while remaining > 0 {
        let want = remaining.min(buf.len() as u64) as usize;
        let n = file.read(&mut buf[..want])?;
        if n == 0 {
            return Err(anyhow!("unexpected EOF"));
        }
        crc.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        written += n as u64;
        remaining -= n as u64;
    }
    if written == entry.uncompressed {
        if crc.finalize() != entry.crc {
            return Err(anyhow!("zip: checksum error"));
        }
        if entry.flags & 0x8 != 0 {
            let mut descriptor = [0u8; 16];
            file.read_exact(&mut descriptor)?;
            let start = if le32(&descriptor, 0) == DESCRIPTOR_SIGNATURE { 4 } else { 0 };
            if le32(&descriptor, start) != entry.crc {
                return Err(anyhow!("zip: checksum error"));
            }
        }
    }
    Ok(written)
}

/// Go `extractPluginPackageContainer`: the payload written to
/// `archive_path` and the signature it carries, after every structural
/// check of the container.
pub fn extract_plugin_package_container(container_path: &str, archive_path: &str) -> Result<(String, PluginPackageSignature)> {
    let mut container = File::open(container_path).map_err(|err| path_error("open", container_path, err))?;
    let info = container.metadata()?;
    if !info.is_file() || info.len() == 0 || info.len() as i64 > PLUGIN_PACKAGE_MAX_CONTAINER_BYTES {
        return Err(anyhow!("signed plugin package must be a non-empty regular file no larger than {PLUGIN_PACKAGE_MAX_CONTAINER_BYTES} bytes"));
    }
    let size = info.len() as i64;
    let (directory_offset, directory_bytes) = validate_plugin_package_zip_directory(&mut container, size)?;
    let entries = read_central_directory(&mut container, directory_offset, directory_bytes)?;
    if entries.len() != 2 {
        return Err(anyhow!("signed plugin package must contain exactly {PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME} and {PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME}"));
    }
    let mut payload: Option<CentralEntry> = None;
    let mut metadata_entry: Option<CentralEntry> = None;
    for entry in &entries {
        let slot = match entry.name.as_str() {
            PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME => &mut payload,
            PLUGIN_PACKAGE_CONTAINER_SIGNATURE_NAME => &mut metadata_entry,
            _ => return Err(anyhow!("signed plugin package contains an unexpected entry")),
        };
        if slot.is_some() {
            return Err(anyhow!("signed plugin package contains duplicate entry {}", veer_gocompat::fmt::quote(&entry.name)));
        }
        if entry.flags & 0x1 != 0 || entry.method != METHOD_STORE || !entry.is_regular() || entry.extra_len != 0 || entry.comment_len != 0 {
            return Err(anyhow!("signed plugin package entry {} uses unsupported ZIP metadata", veer_gocompat::fmt::quote(&entry.name)));
        }
        if entry.compressed != entry.uncompressed {
            return Err(anyhow!("signed plugin package entry {} must not be compressed", veer_gocompat::fmt::quote(&entry.name)));
        }
        *slot = Some(entry.clone());
    }
    let (Some(payload), Some(metadata_entry)) = (payload, metadata_entry) else {
        return Err(anyhow!("signed plugin package is missing required entries"));
    };
    if payload.uncompressed == 0 || payload.uncompressed as i64 > PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES {
        return Err(anyhow!("signed plugin package payload exceeds {PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES} bytes"));
    }
    if metadata_entry.uncompressed == 0 || metadata_entry.uncompressed as i64 > PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES {
        return Err(anyhow!("signed plugin package signature metadata exceeds {PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES} bytes"));
    }
    let entry_bytes = payload.compressed + metadata_entry.compressed;
    let container_bytes = size as u64;
    if entry_bytes > container_bytes || (container_bytes - entry_bytes) as i64 > PLUGIN_PACKAGE_MAX_ZIP_OVERHEAD_BYTES {
        return Err(anyhow!("signed plugin package contains unexpected ZIP padding"));
    }
    let mut metadata_data = Vec::new();
    let read = read_entry(&mut container, &metadata_entry, &mut metadata_data, PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES as u64)
        .map_err(|err| anyhow!("read signed plugin package metadata: {err:#}"))?;
    if read != metadata_entry.uncompressed || read as i64 > PLUGIN_PACKAGE_MAX_SIGNATURE_BYTES {
        return Err(anyhow!("read signed plugin package metadata: entry size changed while reading"));
    }
    let mut metadata = PluginPackageSignatureFile::default();
    decode_plugin_package_signature_file(&metadata_data, &mut metadata)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let archive = options.open(archive_path).map_err(|err| path_error("open", archive_path, err))?;
    let result = (|| -> Result<String> {
        struct Hashing<W: Write>(W, Sha256);
        impl<W: Write> Write for Hashing<W> {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                let n = self.0.write(data)?;
                self.1.update(&data[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                self.0.flush()
            }
        }
        let mut out = Hashing(io::BufWriter::new(archive), Sha256::new());
        let written = read_entry(&mut container, &payload, &mut out, PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES as u64)?;
        out.flush()?;
        if written != payload.uncompressed || written as i64 > PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES {
            return Err(anyhow!("signed plugin package payload size changed while reading"));
        }
        let digest: String = out.1.finalize().iter().map(|b| format!("{b:02x}")).collect();
        if digest != metadata.archive_sha256 {
            return Err(anyhow!("signed plugin package payload digest does not match signature metadata"));
        }
        Ok(digest)
    })();
    match result {
        Ok(digest) => Ok((digest, PluginPackageSignature { signer_id: metadata.signer_id, public_key: metadata.public_key, signature: metadata.signature })),
        Err(err) => {
            let _ = std::fs::remove_file(archive_path);
            Err(err)
        }
    }
}

/// Go `decodePluginPackageSignatureFile`: strict JSON, one value, valid.
pub fn decode_plugin_package_signature_file(data: &[u8], target: &mut PluginPackageSignatureFile) -> Result<()> {
    let mut decoder = Decoder::new(data);
    decoder.disallow_unknown_fields();
    decoder.decode(target).map_err(|err| anyhow!("decode signed plugin package metadata: {err}"))?;
    let mut trailing = EmptyStruct;
    match decoder.decode(&mut trailing) {
        Err(err) if err.is_eof() => {}
        _ => return Err(anyhow!("signed plugin package metadata contains trailing JSON")),
    }
    validate_plugin_package_signature_file(target)
}

fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Go `validatePluginPackageSignatureFile`.
pub fn validate_plugin_package_signature_file(value: &PluginPackageSignatureFile) -> Result<()> {
    if value.version != PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION {
        return Err(anyhow!("signed plugin package metadata version is unsupported"));
    }
    if !lower_hex(&value.signer_id, 32) {
        return Err(anyhow!("signed plugin package signer id is invalid"));
    }
    if !lower_hex(&value.archive_sha256, 64) {
        return Err(anyhow!("signed plugin package archive digest is invalid"));
    }
    let identity = pending::decode_plugin_trust_public_key(&value.public_key).map(|key| pending::plugin_trust_key_id(&key));
    if !identity.is_ok_and(|id| id == value.signer_id) {
        return Err(anyhow!("signed plugin package signer identity is invalid"));
    }
    pending::decode_plugin_package_signature(&value.signature)?;
    if GoTime::parse(RFC3339_NANO, &value.created_at).is_err() {
        return Err(anyhow!("signed plugin package creation time is invalid"));
    }
    Ok(())
}

/// Items of plugin_package_trust.go (3c-12) and plugin_package_cli.go
/// (3c-13) the container needs.
pub mod pending {
    use anyhow::{anyhow, Result};

    /// The trust core's decoders (plugin_package_trust.rs, 3c-12).
    pub use crate::plugin_package_trust::{decode_plugin_package_signature, decode_plugin_trust_public_key, plugin_trust_key_id};

    /// Go `readPluginCLIRegularFile` (plugin_package_cli.go,
    /// RIIR-NEEDS(3c-13), faithful): the absolute path, data and metadata of
    /// a non-empty regular file of at most `max_bytes` (not a symlink).
    pub fn read_plugin_cli_regular_file(path: &str, max_bytes: i64) -> Result<(String, Vec<u8>, std::fs::Metadata)> {
        let abs = crate::plugin_control_runtime::pending::filepath_abs(path)?;
        let info = std::fs::symlink_metadata(&abs).map_err(|err| anyhow::Error::new(veer_gocompat::os::PathError::new("lstat", &abs, err)))?;
        if info.file_type().is_symlink() || !info.is_file() || info.len() == 0 || info.len() as i64 > max_bytes {
            return Err(anyhow!("path must be a non-empty regular file no larger than {max_bytes} bytes"));
        }
        let data = std::fs::read(&abs).map_err(|err| anyhow::Error::new(veer_gocompat::os::PathError::new("open", &abs, err)))?;
        if data.len() as u64 != info.len() {
            return Err(anyhow!("file changed while reading"));
        }
        Ok((abs, data, info))
    }
}

#[cfg(test)]
mod tests;
