//! Port of internal/app/plugin_state_backup.go: `veer plugin backup`, a
//! consistent copy of the plugin state (the SQLite database through
//! `VACUUM INTO`, the secret keyring, the plugins directory and the package
//! state directory) as one deterministic `.tar.gz` with a SHA-256 manifest
//! (`backup.json`, the first entry). The live state is fingerprinted before
//! and after the copy; a change while it ran retries (three attempts).
//!
//! The archive and its manifest are a contract: a backup Go wrote restores
//! under Rust (plugin_state_restore.rs) and the other way round. The bytes
//! of the gzip stream are not (Go's deflate differs from miniz); every
//! entry is a USTAR regular file, mode 0600, owner 0, time 0, as Go wrote
//! them.

use std::io::{Read, Write};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::json;
use veer_gocompat::time::GoTime;
use veer_store::Db;

use crate::config::{go_trim_space, normalize_plugins_dir};
use crate::model::{PluginStateBackupFile, PluginStateBackupManifest, PluginStateBackupResult};
use crate::plugin_control_operations::pending::{PLUGIN_SECRET_KEYRING_MAX_BYTES, PLUGIN_SECRET_KEY_FILE_SUFFIX};
use crate::plugin_paths::path_within_root;
use crate::plugin_runtime::{DEFAULT_PLUGINS_DIR, PLUGIN_RUNTIME_VERSION};

pub const PLUGIN_STATE_BACKUP_FORMAT_VERSION: i64 = 1;
pub const PLUGIN_STATE_BACKUP_MAX_ENTRIES: usize = 32768;
pub const PLUGIN_STATE_BACKUP_MAX_FILE_BYTES: i64 = 2 << 30;
pub const PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES: i64 = 16 << 30;
pub const PLUGIN_STATE_BACKUP_ATTEMPTS: usize = 3;
pub const PLUGIN_STATE_BACKUP_MANIFEST_PATH: &str = "backup.json";

/// Go `pluginStateBackupSource`.
#[derive(Debug, Clone, Default)]
pub struct PluginStateBackupSource {
    pub disk_path: String,
    pub archive_path: String,
    pub size: i64,
    pub digest: String,
}

/// Go `runPluginStateBackupCLI`: `veer plugin backup --output <file>`.
pub fn run_plugin_state_backup_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin backup");
    flags.string("database", "forward.db", "Veer SQLite database path");
    flags.string("plugins-dir", DEFAULT_PLUGINS_DIR, "managed plugins directory");
    flags.string("output", "", "output backup .tar.gz path");
    flags.bool("force", false, "replace an existing regular output file");
    if let Err(err) = flags.parse(args, stderr) {
        return match err {
            veer_gocompat::flag::ParseError::Help => Ok(()),
            veer_gocompat::flag::ParseError::Invalid(message) => Err(anyhow!("{message}")),
        };
    }
    let output = flags.get_string("output");
    if flags.narg() != 0 || go_trim_space(&output).is_empty() {
        return Err(anyhow!("plugin backup requires --output and no positional arguments"));
    }
    let mut database = flags.get_string("database");
    let mut plugins_dir = flags.get_string("plugins-dir");
    pending::apply_install_state_defaults(&flags, &mut database, &mut plugins_dir, stderr);
    let db_path = paths::abs(go_trim_space(&database))?;
    let plugin_root = paths::abs(&normalize_plugins_dir(&plugins_dir))?;
    let target = paths::abs(go_trim_space(&output))?;
    let result = create_plugin_state_backup(&db_path, &plugin_root, &target, flags.get_bool("force"))?;
    pending::write_plugin_package_cli_json(stdout, &result)
}

/// Go `createPluginStateBackup`.
pub fn create_plugin_state_backup(database_path: &str, plugins_root: &str, output: &str, force: bool) -> Result<PluginStateBackupResult> {
    validate_plugin_state_backup_inputs(database_path, plugins_root, output, force)?;
    let db = crate::db::init_db(database_path).map_err(|err| anyhow!("open backup database: {err:#}"))?;
    struct CloseDb(Db);
    impl Drop for CloseDb {
        fn drop(&mut self) {
            let _ = self.0.close();
        }
    }
    let db = CloseDb(db);
    let work_dir = veer_gocompat::os::mkdir_temp(&paths::dir(output), ".veer-plugin-backup-*")?;
    struct RemoveAll(String);
    impl Drop for RemoveAll {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _work = RemoveAll(work_dir.clone());

    let key_path = format!("{database_path}{PLUGIN_SECRET_KEY_FILE_SUFFIX}");
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..PLUGIN_STATE_BACKUP_ATTEMPTS {
        let before = plugin_state_backup_live_fingerprint(plugins_root, &key_path)?;
        let snapshot_path = paths::join(&work_dir, &format!("database-{attempt}.db"));
        vacuum_plugin_state_backup_database(Some(&db.0), &snapshot_path)?;
        let mut key_snapshot = String::new();
        if bounded_regular_file_exists(&key_path, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)? {
            key_snapshot = paths::join(&work_dir, &format!("secrets-{attempt}.key"));
            copy_plugin_state_backup_file(&key_path, &key_snapshot, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)?;
        }
        let sources = collect_plugin_state_backup_sources(&snapshot_path, &key_snapshot, plugins_root)?;
        let created_at = GoTime::now().utc();
        let archive_temp = paths::join(&work_dir, &format!("backup-{attempt}.tar.gz"));
        let manifest = write_plugin_state_backup_archive(&archive_temp, &sources, &created_at)?;
        let after = plugin_state_backup_live_fingerprint(plugins_root, &key_path)?;
        if before != after {
            last_err = Some(anyhow!("plugin state changed while creating backup"));
            continue;
        }
        install_plugin_state_backup_output(&archive_temp, output, force)?;
        let digest = crate::plugin_object::sha256_file(output)?;
        let size = std::fs::metadata(output).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("stat", output, &err)))?.len();
        return Ok(PluginStateBackupResult {
            archive: output.to_string(),
            archive_sha256: digest,
            bytes: size as i64,
            files: manifest.files.len() as i64,
            created_at: manifest.created_at,
        });
    }
    Err(last_err.unwrap_or_else(|| anyhow!("plugin state changed while creating backup")))
}

/// Go `validatePluginStateBackupInputs`.
pub fn validate_plugin_state_backup_inputs(database_path: &str, plugins_root: &str, output: &str, force: bool) -> Result<()> {
    // Go walks a map (any order); every input is checked.
    for (label, value) in [("database", database_path), ("plugins directory", plugins_root), ("output", output)] {
        if go_trim_space(value).is_empty() {
            return Err(anyhow!("{label} path is required"));
        }
    }
    let info = fsx::lstat(database_path)?;
    if info.file_type().is_symlink() || !info.is_file() {
        return Err(anyhow!("backup database must be a regular file"));
    }
    match std::fs::symlink_metadata(output) {
        Ok(existing) => {
            if !force || existing.file_type().is_symlink() || !existing.is_file() {
                return Err(anyhow!("backup output already exists"));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", output, &err))),
    }
    for root in [plugins_root.to_string(), format!("{plugins_root}{}", pending::PLUGIN_PACKAGE_STATE_SUFFIX)] {
        if root == output || path_within_root(&root, output) {
            return Err(anyhow!("backup output must be outside managed plugin directories"));
        }
    }
    Ok(())
}

/// Go `vacuumPluginStateBackupDatabase`: `VACUUM INTO` a fresh file, mode
/// 0600.
pub fn vacuum_plugin_state_backup_database(db: Option<&Db>, destination: &str) -> Result<()> {
    let Some(db) = db else { return Err(anyhow!("backup database is unavailable")) };
    fsx::remove_if_exists(destination)?;
    let quoted = format!("'{}'", destination.replace('\'', "''"));
    veer_store::RuleStore::exec(db, &format!("VACUUM INTO {quoted}"), &[]).map_err(|err| anyhow!("snapshot plugin database: {err:#}"))?;
    fsx::chmod(destination, 0o600)
}

/// Go `pluginStateBackupLiveFingerprint`: the plugins directory, the
/// package state (without volatile uploads and staging) and the keyring.
pub fn plugin_state_backup_live_fingerprint(plugins_root: &str, key_path: &str) -> Result<String> {
    let mut parts: Vec<String> = Vec::with_capacity(3);
    parts.push(plugin_state_directory_fingerprint(plugins_root, None)?);
    parts.push(plugin_state_directory_fingerprint(&format!("{plugins_root}{}", pending::PLUGIN_PACKAGE_STATE_SUFFIX), Some(plugin_state_backup_skip_volatile))?);
    if bounded_regular_file_exists(key_path, PLUGIN_SECRET_KEYRING_MAX_BYTES as i64)? {
        parts.push(crate::plugin_object::sha256_file(key_path)?);
    } else {
        parts.push("no-keyring".to_string());
    }
    Ok(hex(&Sha256::digest(parts.join("\n").as_bytes())))
}

/// The live-state fingerprint of a directory: Go
/// `buildPluginDirectoryFingerprintWithSkip` (plugin_hot_reload.go). It is
/// only compared within one backup run, never stored, so the text hashed
/// is this port's own: every entry's relative path, type, mode and size,
/// file contents up to 16 MiB (modification time above), symlink targets;
/// the first error fails it as in Go.
fn plugin_state_directory_fingerprint(root: &str, skip: Option<fn(&str, bool) -> bool>) -> Result<String> {
    const CONTENT_HASH_MAX_BYTES: u64 = 16 << 20;
    let mut hash = Sha256::new();
    hash.update(b"root=.\n");
    let info = match std::fs::symlink_metadata(root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            hash.update(b"missing\n");
            return Ok(hex(&hash.finalize()));
        }
        Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", root, &err))),
        Ok(info) => info,
    };
    if !info.is_dir() {
        return Err(anyhow!("plugins_dir {} is not a directory", veer_gocompat::fmt::quote(root)));
    }
    let mut first_err: Option<anyhow::Error> = None;
    fsx::walk_dir(root, &mut |rel, entry| {
        let entry = match entry {
            Err(err) => {
                hash.update(format!("walk-error path={rel} err={err:#}\n").as_bytes());
                first_err.get_or_insert(err);
                return fsx::Walk::Continue;
            }
            Ok(entry) => entry,
        };
        if skip.is_some_and(|skip| skip(rel, entry.is_dir)) {
            return fsx::Walk::Skip;
        }
        let mode = fsx::mode_bits(&entry.metadata);
        if entry.is_dir {
            hash.update(format!("path={rel} mode={mode:o} type=dir\n").as_bytes());
        } else if entry.metadata.file_type().is_symlink() {
            hash.update(format!("path={rel} mode={mode:o} type=symlink\n").as_bytes());
            match std::fs::read_link(&entry.path) {
                Ok(target) => hash.update(format!("symlink-target path={rel} target={}\n", target.to_string_lossy()).as_bytes()),
                Err(err) => {
                    hash.update(format!("symlink-error path={rel}\n").as_bytes());
                    first_err.get_or_insert(anyhow!("{}", veer_gocompat::os::path_error("readlink", &entry.path, &err)));
                }
            }
        } else if entry.metadata.is_file() {
            let size = entry.metadata.len();
            hash.update(format!("path={rel} mode={mode:o} size={size} type=file\n").as_bytes());
            if size > CONTENT_HASH_MAX_BYTES {
                hash.update(format!("content-skip path={rel} mtime={}\n", fsx::mtime_nanos(&entry.metadata)).as_bytes());
            } else {
                match crate::plugin_object::sha256_file(&entry.path) {
                    Ok(sum) => hash.update(format!("content-sha256 path={rel} sha256={sum}\n").as_bytes()),
                    Err(err) => {
                        hash.update(format!("content-error path={rel}\n").as_bytes());
                        first_err.get_or_insert(err);
                    }
                }
            }
        } else {
            hash.update(format!("path={rel} mode={mode:o} size={} mtime={} type=other\n", entry.metadata.len(), fsx::mtime_nanos(&entry.metadata)).as_bytes());
        }
        fsx::Walk::Continue
    });
    match first_err {
        Some(err) => Err(err),
        None => Ok(hex(&hash.finalize())),
    }
}

/// Go `boundedRegularFileExists`: false when missing, an error when it is
/// not a regular file of 1..=max bytes.
pub fn bounded_regular_file_exists(path: &str, max_bytes: i64) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", path, &err))),
        Ok(info) => {
            if info.file_type().is_symlink() || !info.is_file() || info.len() == 0 || info.len() as i64 > max_bytes {
                return Err(anyhow!("{path} is not a bounded regular file"));
            }
            Ok(true)
        }
    }
}

/// Go `copyPluginStateBackupFile`: a new file (mode 0600) with at most
/// `max_bytes` of `source`, synced.
pub fn copy_plugin_state_backup_file(source: &str, destination: &str, max_bytes: i64) -> Result<()> {
    let mut input = std::fs::File::open(source).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", source, &err)))?;
    let mut output = fsx::create_new(destination)?;
    let mut limited = (&mut input).take(max_bytes as u64 + 1);
    let copied = std::io::copy(&mut limited, &mut output);
    let synced = output.sync_all();
    drop(output);
    let written = copied.map_err(|err| anyhow!("{}", veer_gocompat::os::io_text(&err)))?;
    if written as i64 > max_bytes {
        return Err(anyhow!("backup source exceeds {max_bytes} bytes"));
    }
    synced.map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("sync", destination, &err)))
}

/// Go `collectPluginStateBackupSources`: the database snapshot, the
/// keyring copy and every regular file of the two plugin roots (no
/// symlinks, no special files), sorted by archive path, within the entry
/// and size limits.
pub fn collect_plugin_state_backup_sources(database_snapshot: &str, key_snapshot: &str, plugins_root: &str) -> Result<Vec<PluginStateBackupSource>> {
    let mut sources: Vec<PluginStateBackupSource> = Vec::new();
    add_plugin_state_backup_file(&mut sources, database_snapshot, "database/forward.db")?;
    if !key_snapshot.is_empty() {
        add_plugin_state_backup_file(&mut sources, key_snapshot, &format!("database/forward.db{PLUGIN_SECRET_KEY_FILE_SUFFIX}"))?;
    }
    for (disk, name) in [(plugins_root.to_string(), "plugins"), (format!("{plugins_root}{}", pending::PLUGIN_PACKAGE_STATE_SUFFIX), "state")] {
        let info = match std::fs::symlink_metadata(&disk) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", &disk, &err))),
            Ok(info) => info,
        };
        if info.file_type().is_symlink() || !info.is_dir() {
            return Err(anyhow!("backup root {disk} must be a regular directory"));
        }
        let mut failure: Option<anyhow::Error> = None;
        fsx::walk_dir(&disk, &mut |rel, entry| {
            let entry = match entry {
                Err(err) => {
                    failure = Some(err);
                    return fsx::Walk::Stop;
                }
                Ok(entry) => entry,
            };
            if name == "state" && plugin_state_backup_skip_volatile(rel, entry.is_dir) {
                return fsx::Walk::Skip;
            }
            if entry.metadata.file_type().is_symlink() {
                failure = Some(anyhow!("backup source contains symbolic link {}", entry.path));
                return fsx::Walk::Stop;
            }
            if entry.is_dir {
                return fsx::Walk::Continue;
            }
            if !entry.metadata.is_file() {
                failure = Some(anyhow!("backup source contains unsupported file {}", entry.path));
                return fsx::Walk::Stop;
            }
            if let Err(err) = add_plugin_state_backup_file(&mut sources, &entry.path, &format!("{name}/{rel}")) {
                failure = Some(err);
                return fsx::Walk::Stop;
            }
            fsx::Walk::Continue
        });
        if let Some(err) = failure {
            return Err(err);
        }
    }
    if sources.len() > PLUGIN_STATE_BACKUP_MAX_ENTRIES {
        return Err(anyhow!("plugin backup contains more than {PLUGIN_STATE_BACKUP_MAX_ENTRIES} files"));
    }
    sources.sort_by(|a, b| a.archive_path.cmp(&b.archive_path));
    let mut total: i64 = 0;
    for source in &sources {
        if total > PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES - source.size {
            return Err(anyhow!("plugin backup exceeds {PLUGIN_STATE_BACKUP_MAX_TOTAL_BYTES} bytes"));
        }
        total += source.size;
    }
    Ok(sources)
}

/// Go `pluginStateBackupSkipVolatile`: blob uploads and core staging are
/// not backed up.
pub fn plugin_state_backup_skip_volatile(rel: &str, _is_dir: bool) -> bool {
    let rel = rel.replace('\\', "/");
    let uploads = pending::PLUGIN_BLOB_UPLOAD_DIRECTORY_NAME;
    rel == uploads || rel.starts_with(&format!("{uploads}/")) || rel == "cores/.staging" || rel.starts_with("cores/.staging/")
}

/// Go `addPluginStateBackupFile`.
pub fn add_plugin_state_backup_file(sources: &mut Vec<PluginStateBackupSource>, disk_path: &str, archive_path: &str) -> Result<()> {
    let archive_path = match pending::normalize_plugin_package_entry_name(archive_path) {
        Ok(name) if !name.is_empty() => name,
        Ok(name) => return Err(anyhow!("invalid backup path {}", veer_gocompat::fmt::quote(&name))),
        // Go quotes the value its failing call returned: "".
        Err(_) => return Err(anyhow!("invalid backup path {}", veer_gocompat::fmt::quote(""))),
    };
    let info = fsx::lstat(disk_path)?;
    if info.file_type().is_symlink() || !info.is_file() || info.len() as i64 > PLUGIN_STATE_BACKUP_MAX_FILE_BYTES {
        return Err(anyhow!("backup file {disk_path} is invalid or exceeds {PLUGIN_STATE_BACKUP_MAX_FILE_BYTES} bytes"));
    }
    let digest = crate::plugin_object::sha256_file(disk_path)?;
    sources.push(PluginStateBackupSource { disk_path: disk_path.to_string(), archive_path, size: info.len() as i64, digest });
    Ok(())
}

/// Go `writePluginStateBackupArchive`: the manifest (indented JSON and a
/// newline) as the first entry, then every source, each read through a
/// hash that must still match the collected digest.
pub fn write_plugin_state_backup_archive(destination: &str, sources: &[PluginStateBackupSource], created_at: &GoTime) -> Result<PluginStateBackupManifest> {
    let manifest = PluginStateBackupManifest {
        format_version: PLUGIN_STATE_BACKUP_FORMAT_VERSION,
        created_at: created_at.utc().format_rfc3339_nano(),
        runtime_version: PLUGIN_RUNTIME_VERSION.to_string(),
        files: sources
            .iter()
            .map(|source| PluginStateBackupFile { path: source.archive_path.clone(), sha256: source.digest.clone(), bytes: source.size })
            .collect::<Vec<_>>()
            .into(),
    };
    let mut manifest_data = json::marshal_indent(&manifest, "", "  ").map_err(|err| anyhow!("{err}"))?;
    manifest_data.push(b'\n');
    let file = fsx::create_new(destination)?;
    let result = (|| -> Result<std::fs::File> {
        let gzip = flate2::GzBuilder::new().mtime(0).operating_system(255).write(file, flate2::Compression::default());
        let mut tar = tar::Builder::new(gzip);
        write_backup_entry(&mut tar, PLUGIN_STATE_BACKUP_MANIFEST_PATH, manifest_data.len() as u64, &mut manifest_data.as_slice())?;
        for source in sources {
            let input = std::fs::File::open(&source.disk_path).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("open", &source.disk_path, &err)))?;
            let mut reader = HashingReader { inner: input, hash: Sha256::new() };
            write_backup_entry(&mut tar, &source.archive_path, source.size as u64, &mut reader)?;
            if hex(&reader.hash.finalize()) != source.digest {
                return Err(anyhow!("backup source {} changed while reading", source.archive_path));
            }
        }
        let gzip = tar.into_inner()?;
        let file = gzip.finish()?;
        file.sync_all()?;
        Ok(file)
    })();
    match result {
        Ok(file) => {
            drop(file);
            Ok(manifest)
        }
        Err(err) => {
            let _ = std::fs::remove_file(destination);
            Err(err)
        }
    }
}

struct HashingReader<R: Read> {
    inner: R,
    hash: Sha256,
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
}

/// One regular entry as Go's `tar.Writer` wrote it: USTAR, mode 0600, uid
/// and gid 0, time 0, exactly `size` bytes of `reader`.
fn write_backup_entry<W: Write>(tar: &mut tar::Builder<W>, name: &str, size: u64, reader: &mut dyn Read) -> Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_mode(0o600);
    header.set_size(size);
    header.set_mtime(0);
    header.set_uid(0);
    header.set_gid(0);
    let mut exact = ExactReader { inner: reader, remaining: size };
    tar.append_data(&mut header, name, &mut exact)?;
    if exact.remaining != 0 {
        return Err(anyhow!("unexpected EOF"));
    }
    Ok(())
}

/// Reads exactly `remaining` bytes (Go `io.CopyN`); a short source is an
/// unexpected EOF.
struct ExactReader<'a> {
    inner: &'a mut dyn Read,
    remaining: u64,
}

impl Read for ExactReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 {
            return Ok(0);
        }
        let limit = buf.len().min(self.remaining as usize);
        let n = self.inner.read(&mut buf[..limit])?;
        if n == 0 {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "unexpected EOF"));
        }
        self.remaining -= n as u64;
        Ok(n)
    }
}

/// Go `installPluginStateBackupOutput`: the finished archive renamed to the
/// output (an existing regular file only with `force`), mode 0600.
pub fn install_plugin_state_backup_output(source: &str, output: &str, force: bool) -> Result<()> {
    veer_gocompat::os::mkdir_all(&paths::dir(output), 0o750)?;
    match std::fs::symlink_metadata(output) {
        Ok(existing) => {
            if !force || existing.file_type().is_symlink() || !existing.is_file() {
                return Err(anyhow!("backup output already exists"));
            }
            std::fs::remove_file(output).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("remove", output, &err)))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(anyhow!("{}", veer_gocompat::os::path_error("lstat", output, &err))),
    }
    fsx::rename(source, output)?;
    fsx::chmod(output, 0o600)
}

pub(crate) fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect()
}

/// Go `path/filepath` for the state paths: Unix rules on Unix; off Unix
/// (portable tests only) the same rules on `/`-separated paths with a
/// drive volume.
pub(crate) mod paths {
    use anyhow::Result;

    #[cfg(not(unix))]
    fn slashed(path: &str) -> String {
        path.replace('\\', "/")
    }

    #[cfg(unix)]
    fn slashed(path: &str) -> String {
        path.to_string()
    }

    /// Go `filepath.Clean`.
    pub fn clean(path: &str) -> String {
        veer_gocompat::filepath::clean(&slashed(path))
    }

    /// Go `filepath.Abs`.
    pub fn abs(path: &str) -> Result<String> {
        let path = slashed(path);
        let absolute = path.starts_with('/') || (cfg!(not(unix)) && path.len() >= 2 && path.as_bytes()[1] == b':');
        if absolute {
            return Ok(clean(&path));
        }
        let cwd = slashed(&std::env::current_dir()?.to_string_lossy());
        Ok(clean(&format!("{cwd}/{path}")))
    }

    /// Go `filepath.Join` of two parts.
    pub fn join(a: &str, b: &str) -> String {
        clean(&format!("{}/{}", slashed(a), slashed(b)))
    }

    /// Go `filepath.Dir`.
    pub fn dir(path: &str) -> String {
        veer_gocompat::filepath::dir(&slashed(path))
    }

    /// Go `sameFilePath` (plugin_state_restore.go): equal after Clean,
    /// ignoring case on Windows.
    pub fn same_file_path(a: &str, b: &str) -> bool {
        let (a, b) = (clean(a), clean(b));
        if cfg!(windows) {
            return veer_gocompat::strings::equal_fold(&a, &b);
        }
        a == b
    }
}

/// File operations with Go's error texts.
pub(crate) mod fsx {
    use std::fs::{File, Metadata};

    use anyhow::{anyhow, Result};

    fn path_err(op: &str, path: &str, err: &std::io::Error) -> anyhow::Error {
        anyhow!("{}", veer_gocompat::os::path_error(op, path, err))
    }

    /// Go `os.Lstat`.
    pub fn lstat(path: &str) -> Result<Metadata> {
        std::fs::symlink_metadata(path).map_err(|err| path_err("lstat", path, &err))
    }

    /// Go `os.Remove` of a path that may be missing.
    pub fn remove_if_exists(path: &str) -> Result<()> {
        match std::fs::remove_file(path) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(path_err("remove", path, &err)),
            _ => Ok(()),
        }
    }

    /// Go `os.OpenFile(path, O_CREATE|O_EXCL|O_WRONLY, 0o600)`.
    pub fn create_new(path: &str) -> Result<File> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path).map_err(|err| path_err("open", path, &err))
    }

    /// Go `os.Chmod` (permission bits; nothing off Unix, where Go changes
    /// only the read-only flag, which 0600 leaves writable).
    pub fn chmod(path: &str, mode: u32) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|err| path_err("chmod", path, &err))?;
        }
        #[cfg(not(unix))]
        let _ = (path, mode);
        Ok(())
    }

    /// Go `os.Rename`.
    pub fn rename(from: &str, to: &str) -> Result<()> {
        std::fs::rename(from, to).map_err(|err| anyhow!("{}", veer_gocompat::os::LinkError::new("rename", from, to, err)))
    }

    /// Go `os.Mkdir(path, 0o700)`.
    pub fn mkdir(path: &str) -> Result<()> {
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(path).map_err(|err| path_err("mkdir", path, &err))
    }

    /// Go `os.RemoveAll`.
    pub fn remove_all(path: &str) -> Result<()> {
        match std::fs::symlink_metadata(path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(path_err("lstat", path, &err)),
            Ok(info) if info.is_dir() => std::fs::remove_dir_all(path).map_err(|err| path_err("unlinkat", path, &err)),
            Ok(_) => std::fs::remove_file(path).map_err(|err| path_err("remove", path, &err)),
        }
    }

    /// The permission and type bits of `metadata` (Go `FileMode`'s
    /// meaning, Unix bits).
    pub fn mode_bits(metadata: &Metadata) -> u32 {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            metadata.mode()
        }
        #[cfg(not(unix))]
        {
            if metadata.permissions().readonly() {
                0o444
            } else {
                0o666
            }
        }
    }

    pub fn mtime_nanos(metadata: &Metadata) -> i128 {
        metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|duration| duration.as_nanos() as i128)
            .unwrap_or_default()
    }

    /// One entry of [`walk_dir`].
    pub struct WalkEntry {
        pub path: String,
        pub is_dir: bool,
        pub metadata: Metadata,
    }

    /// What [`walk_dir`]'s visitor wants next.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Walk {
        Continue,
        /// Go `filepath.SkipDir` (for a file: skip it).
        Skip,
        /// Stop the walk (Go: the visitor's error).
        Stop,
    }

    /// Go `filepath.WalkDir` below `root` (not visiting the root itself):
    /// entries in lexical order, the visitor given the slash-separated path
    /// relative to the root; a directory that cannot be read is reported
    /// as an error entry.
    pub fn walk_dir(root: &str, visit: &mut dyn FnMut(&str, Result<WalkEntry>) -> Walk) -> bool {
        fn walk(dir: &str, prefix: &str, visit: &mut dyn FnMut(&str, Result<WalkEntry>) -> Walk) -> bool {
            let mut names: Vec<String> = match std::fs::read_dir(dir) {
                Ok(entries) => entries.filter_map(|entry| entry.ok()).map(|entry| entry.file_name().to_string_lossy().into_owned()).collect(),
                Err(err) => {
                    return visit(if prefix.is_empty() { "." } else { prefix.trim_end_matches('/') }, Err(path_err("open", dir, &err))) != Walk::Stop;
                }
            };
            names.sort();
            for name in names {
                let path = super::paths::join(dir, &name);
                let rel = format!("{prefix}{name}");
                let metadata = match std::fs::symlink_metadata(&path) {
                    Ok(metadata) => metadata,
                    Err(err) => {
                        if visit(&rel, Err(path_err("lstat", &path, &err))) == Walk::Stop {
                            return false;
                        }
                        continue;
                    }
                };
                let is_dir = metadata.is_dir();
                match visit(&rel, Ok(WalkEntry { path: path.clone(), is_dir, metadata })) {
                    Walk::Stop => return false,
                    Walk::Skip => continue,
                    Walk::Continue => {}
                }
                if is_dir && !walk(&path, &format!("{rel}/"), visit) {
                    return false;
                }
            }
            true
        }
        walk(root, "", visit)
    }
}

/// Items of other groups' Go files the backup and restore need.
pub mod pending {
    use std::io::Write;

    use anyhow::{anyhow, Result};
    use veer_gocompat::flag::FlagSet;
    use veer_gocompat::json;

    /// Go `pluginPackageStateSuffix` (plugin_package_types.go,
    /// RIIR-NEEDS(3c-12), faithful).
    pub const PLUGIN_PACKAGE_STATE_SUFFIX: &str = ".veer-state";

    /// Go `pluginBlobUploadDirectoryName` (plugin_blob_store.go,
    /// RIIR-NEEDS(3c-11), faithful).
    pub const PLUGIN_BLOB_UPLOAD_DIRECTORY_NAME: &str = "blob-uploads";

    /// Go `veerCLIDatabaseFile` (cli_main.go, RIIR-NEEDS(coordinator),
    /// faithful).
    pub const VEER_CLI_DATABASE_FILE: &str = "forward.db";

    /// Go `writePluginPackageCLIJSON` (plugin_package_cli.go,
    /// RIIR-NEEDS(3c-13), faithful): `json.Encoder` with a two-space
    /// indent.
    pub fn write_plugin_package_cli_json<T: json::Marshal + ?Sized>(w: &mut dyn Write, value: &T) -> Result<()> {
        let mut data = json::marshal_indent(value, "", "  ").map_err(|err| anyhow!("{err}"))?;
        data.push(b'\n');
        w.write_all(&data)?;
        Ok(())
    }

    /// Go `applyInstallStateDefaults` (cli_main.go, RIIR-NEEDS(coordinator),
    /// faithful): with no `--database` and no database in the current
    /// directory, the install beside the executable.
    pub fn apply_install_state_defaults(flags: &FlagSet, database: &mut String, plugins: &mut String, stderr: &mut dyn Write) {
        let Ok(executable) = std::env::current_exe() else { return };
        let install_dir = executable.parent().map(|dir| dir.to_string_lossy().into_owned()).unwrap_or_default();
        apply_install_state_defaults_from(&install_dir, flags, database, plugins, stderr);
    }

    /// Go `applyInstallStateDefaultsFrom`.
    pub fn apply_install_state_defaults_from(install_dir: &str, flags: &FlagSet, database: &mut String, plugins: &mut String, stderr: &mut dyn Write) {
        let set = flags.visit();
        if set.iter().any(|name| name == "database") {
            return;
        }
        if std::fs::metadata(database.as_str()).is_ok() {
            return;
        }
        let candidate = super::paths::join(install_dir, VEER_CLI_DATABASE_FILE);
        match std::fs::metadata(&candidate) {
            Ok(info) if info.is_file() => {}
            _ => return,
        }
        *database = candidate;
        if !set.iter().any(|name| name == "plugins-dir") {
            *plugins = install_plugins_dir(install_dir);
        }
        let _ = writeln!(stderr, "using the Veer install in {install_dir} (pass --database and --plugins-dir to override)");
    }

    veer_gocompat::go_json_struct! {
        #[derive(Debug, Clone, Default)]
        struct InstallConfig ["app.installConfig"] {
            plugins_dir: String => "plugins_dir",
        }
    }

    /// Go `installPluginsDir`: plugins_dir of the install's config.json,
    /// relative to the install.
    fn install_plugins_dir(install_dir: &str) -> String {
        let mut value = crate::plugin_runtime::DEFAULT_PLUGINS_DIR.to_string();
        if let Ok(data) = std::fs::read(super::paths::join(install_dir, "config.json")) {
            let mut cfg = InstallConfig::default();
            if json::unmarshal(&data, &mut cfg).is_ok() {
                value = crate::config::normalize_plugins_dir(&cfg.plugins_dir);
            }
        }
        if !value.starts_with('/') && !(cfg!(not(unix)) && value.as_bytes().get(1) == Some(&b':')) {
            value = super::paths::join(install_dir, &value);
        }
        value
    }

    /// Go `normalizePluginPackageEntryName` (plugin_package_archive.go,
    /// RIIR-NEEDS(3c-12), faithful).
    pub fn normalize_plugin_package_entry_name(value: &str) -> Result<String> {
        if value.contains('\0') || value.contains('\\') {
            return Err(anyhow!("plugin package entry {} contains invalid characters", veer_gocompat::fmt::quote(value)));
        }
        let value = value.strip_prefix("./").unwrap_or(value);
        let value = value.strip_suffix('/').unwrap_or(value);
        if value.is_empty() || value == "." {
            return Ok(String::new());
        }
        if value.starts_with('/') {
            return Err(anyhow!("plugin package entry {} is absolute", veer_gocompat::fmt::quote(value)));
        }
        let clean = veer_gocompat::filepath::clean(value);
        if clean == "." || clean == ".." || clean.starts_with("../") || clean != value {
            return Err(anyhow!("plugin package entry {} is not a canonical relative path", veer_gocompat::fmt::quote(value)));
        }
        if !clean.split('/').all(portable_plugin_package_path_component) {
            return Err(anyhow!("plugin package entry {} has an invalid path component", veer_gocompat::fmt::quote(value)));
        }
        Ok(clean)
    }

    /// Go `portablePluginPackagePathComponent` (RIIR-NEEDS(3c-12), faithful).
    fn portable_plugin_package_path_component(component: &str) -> bool {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.len() > 255
            || component.ends_with('.')
            || component.ends_with(' ')
            || component.contains(['<', '>', ':', '"', '|', '?', '*'])
        {
            return false;
        }
        if component.chars().any(|c| (c as u32) < 0x20) {
            return false;
        }
        let base = match component.find('.') {
            Some(index) => &component[..index],
            None => component,
        };
        let upper = base.to_uppercase();
        let upper = upper.as_bytes();
        match upper {
            b"CON" | b"PRN" | b"AUX" | b"NUL" | b"CLOCK$" => false,
            _ => upper.len() != 4 || (&upper[..3] != b"COM" && &upper[..3] != b"LPT") || !(b'1'..=b'9').contains(&upper[3]),
        }
    }
}

#[cfg(test)]
mod tests;
