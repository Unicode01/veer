//! Port of internal/app/plugin_package_archive.go: the package archive
//! (`.tar.gz` with one top-level plugin directory) extracted into a
//! private staging directory under Go's limits (2048 entries, 16 MiB per
//! entry, 128 MiB in all; only directories and regular files; canonical,
//! portable relative names, each once), the strict copy of an installed
//! plugin directory (no symlinks, regular files only), and the bounded
//! write of an uploaded file with its sha256.

use std::cell::Cell;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::rc::Rc;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::fmt::quote;

use crate::plugin_control_runtime::pending::{filepath_abs, filepath_eval_symlinks, filepath_from_slash, filepath_join};
pub use crate::plugin_package_types::{PLUGIN_PACKAGE_MAX_ENTRIES, PLUGIN_PACKAGE_MAX_ENTRY_BYTES, PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES};

fn path_error(op: &str, path: &str, err: io::Error) -> anyhow::Error {
    anyhow::Error::new(veer_gocompat::os::PathError::new(op, path, err))
}

/// `os.OpenFile(path, O_CREATE|O_EXCL|O_WRONLY, mode)`.
fn create_exclusive(path: &str, mode: u32) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    options.open(path)
}

/// `os.MkdirAll(path, 0o700)`.
fn mkdir_all_private(path: &str) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Go `writeBoundedPluginPackageFile`: `reader` into a new private file,
/// its sha256 and size; empty or larger than `max_bytes` is refused.
pub fn write_bounded_plugin_package_file(reader: &mut dyn Read, destination: &str, max_bytes: i64, label: &str) -> Result<(String, i64)> {
    let mut file = create_exclusive(destination, 0o600).map_err(|err| path_error("open", destination, err))?;
    let mut hasher = Sha256::new();
    let mut written: i64 = 0;
    let mut buf = vec![0u8; 64 << 10];
    let mut limited = reader.take(max_bytes as u64 + 1);
    loop {
        let n = match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        file.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        written += n as i64;
    }
    drop(file);
    if written == 0 {
        return Err(anyhow!("{label} is empty"));
    }
    if written > max_bytes {
        return Err(anyhow!("{label} exceeds {max_bytes} bytes"));
    }
    Ok((hasher.finalize().iter().map(|b| format!("{b:02x}")).collect(), written))
}

/// The most a tar archive may hold in front of an entry: its header, a long
/// name, a list of attributes.
const TAR_HEADERS_MAX_BYTES: u64 = 64 << 10;

/// The reader under a tar archive, which ends in an error at headers larger
/// than [`TAR_HEADERS_MAX_BYTES`]. The tar crate reads a long name or a list
/// of attributes into memory, whatever size it says it has, before it returns
/// the entry, so checks of the entry come too late.
pub(crate) struct TarInput<R> {
    inner: R,
    left: Rc<Cell<u64>>,
}

impl<R: Read> Read for TarInput<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let most = buf.len().min(self.left.get().try_into().unwrap_or(usize::MAX));
        if most == 0 && !buf.is_empty() {
            return Err(io::Error::other(format!("tar headers are larger than {TAR_HEADERS_MAX_BYTES} bytes")));
        }
        let n = self.inner.read(&mut buf[..most])?;
        self.left.set(self.left.get() - n as u64);
        Ok(n)
    }
}

/// How far a tar archive may be read ([`bounded_tar`]).
pub(crate) struct TarAllowance(Rc<Cell<u64>>);

impl TarAllowance {
    /// Called for each entry before the next: lets its `size` bytes be read,
    /// or skipped, and the headers after them.
    pub fn entry(&self, size: u64) {
        self.0.set(size.saturating_add(512 + TAR_HEADERS_MAX_BYTES));
    }
}

/// The tar archive `input` holds, for a caller that tells the allowance of
/// every entry it gets.
pub(crate) fn bounded_tar<R: Read>(input: R) -> (tar::Archive<TarInput<R>>, TarAllowance) {
    let left = Rc::new(Cell::new(TAR_HEADERS_MAX_BYTES));
    (tar::Archive::new(TarInput { inner: input, left: left.clone() }), TarAllowance(left))
}

/// Go `extractPluginPackageArchive`: the archive's one top-level directory,
/// extracted beneath `destination`.
pub fn extract_plugin_package_archive(archive_path: &str, destination: &str) -> Result<String> {
    let mut archive = File::open(archive_path).map_err(|err| path_error("open", archive_path, err))?;
    // Go's gzip.NewReader reads and checks the 10-byte header at once.
    let mut header = [0u8; 10];
    let mut read = 0;
    while read < header.len() {
        match archive.read(&mut header[read..]) {
            Ok(0) => break,
            Ok(n) => read += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(anyhow!("open gzip stream: {err}")),
        }
    }
    match read {
        0 => return Err(anyhow!("open gzip stream: EOF")),
        n if n < header.len() => return Err(anyhow!("open gzip stream: unexpected EOF")),
        _ if header[..3] != [0x1f, 0x8b, 8] => return Err(anyhow!("open gzip stream: gzip: invalid header")),
        _ => {}
    }
    io::Seek::seek(&mut archive, io::SeekFrom::Start(0))?;
    let gz = flate2::read::MultiGzDecoder::new(archive);
    mkdir_all_private(destination).map_err(|err| path_error("mkdir", destination, err))?;
    let abs_destination = filepath_abs(destination)?;
    let (mut reader, allowance) = bounded_tar(gz);
    let mut seen = std::collections::HashSet::new();
    let mut top_levels = std::collections::BTreeSet::new();
    let mut entry_count = 0usize;
    let mut extracted_bytes: i64 = 0;
    let entries = reader.entries().map_err(|err| anyhow!("open gzip stream: {err}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|err| anyhow!("read tar entry: {err}"))?;
        entry_count += 1;
        if entry_count > PLUGIN_PACKAGE_MAX_ENTRIES {
            return Err(anyhow!("plugin package contains more than {PLUGIN_PACKAGE_MAX_ENTRIES} entries"));
        }
        // The size as the archive is read by, which attributes may set apart
        // from the one in the header. It counts for an entry nothing is
        // written of too: that is unpacked to be read past.
        let size = i64::try_from(entry.size()).unwrap_or(i64::MAX);
        if size > PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES - extracted_bytes {
            return Err(anyhow!("plugin package extracted content exceeds {PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES} bytes"));
        }
        extracted_bytes += size;
        allowance.entry(size as u64);
        let header_name = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let name = normalize_plugin_package_entry_name(&header_name)?;
        if name.is_empty() {
            continue;
        }
        if !seen.insert(name.clone()) {
            return Err(anyhow!("plugin package contains duplicate entry {}", quote(&name)));
        }
        top_levels.insert(name.split('/').next().unwrap_or_default().to_string());
        if top_levels.len() > 1 {
            return Err(anyhow!("plugin package must contain exactly one top-level plugin directory"));
        }
        let target = filepath_join(&abs_destination, &filepath_from_slash(&name));
        if !crate::plugin_paths::path_within_root(&abs_destination, &target) || target == abs_destination {
            return Err(anyhow!("plugin package entry {} escapes extraction root", quote(&header_name)));
        }
        let kind = entry.header().entry_type();
        match kind.as_byte() {
            b'5' => mkdir_all_private(&target).map_err(|err| anyhow!("create directory {}: {}", quote(&name), veer_gocompat::os::PathError::new("mkdir", &target, err)))?,
            b'0' | 0 => {
                if size > PLUGIN_PACKAGE_MAX_ENTRY_BYTES {
                    return Err(anyhow!("plugin package entry {} exceeds {PLUGIN_PACKAGE_MAX_ENTRY_BYTES} bytes", quote(&name)));
                }
                if let Some(parent) = Path::new(&target).parent() {
                    mkdir_all_private(&parent.to_string_lossy()).map_err(|err| path_error("mkdir", &parent.to_string_lossy(), err))?;
                }
                let mut file = create_exclusive(&target, 0o600).map_err(|err| anyhow!("create entry {}: {}", quote(&name), veer_gocompat::os::PathError::new("open", &target, err)))?;
                let copied = io::copy(&mut (&mut entry).take(size as u64), &mut file);
                match copied {
                    Ok(written) if written as i64 == size => {}
                    Ok(written) => return Err(anyhow!("extract entry {} after {written} bytes: unexpected EOF", quote(&name))),
                    Err(err) => return Err(anyhow!("extract entry {}: {err}", quote(&name))),
                }
            }
            other => return Err(anyhow!("plugin package entry {} uses unsupported tar type {other}", quote(&name))),
        }
    }
    if entry_count == 0 || top_levels.len() != 1 {
        return Err(anyhow!("plugin package must contain exactly one top-level plugin directory"));
    }
    let top_level = top_levels.into_iter().next().unwrap_or_default();
    let plugin_root = filepath_join(&abs_destination, &filepath_from_slash(&top_level));
    if !std::fs::metadata(&plugin_root).is_ok_and(|info| info.is_dir()) {
        return Err(anyhow!("plugin package top-level entry {} is not a directory", quote(&top_level)));
    }
    Ok(plugin_root)
}

/// Go `normalizePluginPackageEntryName`: a canonical relative name of
/// portable components ("" for the archive root).
pub fn normalize_plugin_package_entry_name(value: &str) -> Result<String> {
    if value.contains('\0') || value.contains('\\') {
        return Err(anyhow!("plugin package entry {} contains invalid characters", quote(value)));
    }
    let value = value.strip_prefix("./").unwrap_or(value);
    let value = value.strip_suffix('/').unwrap_or(value);
    if value.is_empty() || value == "." {
        return Ok(String::new());
    }
    if value.starts_with('/') {
        return Err(anyhow!("plugin package entry {} is absolute", quote(value)));
    }
    let clean = veer_gocompat::filepath::clean(value);
    if clean == "." || clean == ".." || clean.starts_with("../") || clean != value {
        return Err(anyhow!("plugin package entry {} is not a canonical relative path", quote(value)));
    }
    if !clean.split('/').all(portable_plugin_package_path_component) {
        return Err(anyhow!("plugin package entry {} has an invalid path component", quote(value)));
    }
    Ok(clean)
}

/// Go `portablePluginPackagePathComponent`: a name every supported file
/// system takes (no Windows device names, reserved characters, trailing
/// dot or space, control characters).
pub fn portable_plugin_package_path_component(component: &str) -> bool {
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
    // Go's strings.ToUpper; no non-ASCII letter upper-cases into the
    // letters of these names (only ı to I and ſ to S leave Unicode), so
    // ASCII is the same test.
    let upper = base.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" => false,
        _ => !matches!(upper.as_bytes(), [b'C', b'O', b'M', b'1'..=b'9'] | [b'L', b'P', b'T', b'1'..=b'9']),
    }
}

/// Go `copyPluginDirectoryStrict`: a copy of the (real) directory
/// `source` at the new `destination`, refusing symlinks and anything but
/// directories and regular files of at most 16 MiB.
pub fn copy_plugin_directory_strict(source: &str, destination: &str) -> Result<()> {
    let abs_source = filepath_abs(source)?;
    let real_source = filepath_eval_symlinks(&abs_source)?;
    let info = std::fs::symlink_metadata(&real_source).map_err(|err| path_error("lstat", &real_source, err))?;
    if !info.is_dir() || info.file_type().is_symlink() {
        return Err(anyhow!("plugin source is not a regular directory"));
    }
    match std::fs::symlink_metadata(destination) {
        Ok(_) => return Err(anyhow!("plugin copy destination already exists")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(path_error("lstat", destination, err)),
    }
    mkdir_all_private(destination).map_err(|err| path_error("mkdir", destination, err))?;
    copy_tree(&real_source, destination, "")
}

/// Go's `filepath.WalkDir` of `copyPluginDirectoryStrict` (lexical order).
fn copy_tree(source: &str, destination: &str, rel: &str) -> Result<()> {
    let dir = if rel.is_empty() { source.to_string() } else { filepath_join(source, rel) };
    let mut entries: Vec<std::fs::DirEntry> = std::fs::read_dir(&dir).map_err(|err| path_error("open", &dir, err))?.collect::<io::Result<_>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let child_rel = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
        let source_path = filepath_join(source, &filepath_from_slash(&child_rel));
        let target = filepath_join(destination, &filepath_from_slash(&child_rel));
        let meta = std::fs::symlink_metadata(&source_path).map_err(|err| path_error("lstat", &source_path, err))?;
        if meta.file_type().is_symlink() {
            return Err(anyhow!("plugin path {child_rel} is a symbolic link"));
        }
        if meta.is_dir() {
            mkdir_all_private(&target).map_err(|err| path_error("mkdir", &target, err))?;
            copy_tree(source, destination, &child_rel)?;
            continue;
        }
        if !meta.is_file() {
            return Err(anyhow!("plugin path {child_rel} has unsupported mode"));
        }
        if meta.len() as i64 > PLUGIN_PACKAGE_MAX_ENTRY_BYTES {
            return Err(anyhow!("plugin path {child_rel} exceeds {PLUGIN_PACKAGE_MAX_ENTRY_BYTES} bytes"));
        }
        copy_plugin_package_file(&source_path, &target)?;
    }
    Ok(())
}

/// Go `copyPluginPackageFile`: at most 16 MiB + 1 into a new 0600 file.
pub fn copy_plugin_package_file(source: &str, destination: &str) -> Result<()> {
    let input = File::open(source).map_err(|err| path_error("open", source, err))?;
    let mut output = create_exclusive(destination, 0o600).map_err(|err| path_error("open", destination, err))?;
    io::copy(&mut input.take(PLUGIN_PACKAGE_MAX_ENTRY_BYTES as u64 + 1), &mut output)?;
    Ok(())
}

/// Go `removePluginPackageManagedPath`: `os.RemoveAll` of a path strictly
/// beneath `root`.
pub fn remove_plugin_package_managed_path(root: &str, target: &str) -> Result<()> {
    let abs_root = filepath_abs(root)?;
    let abs_target = filepath_abs(target)?;
    if abs_target == abs_root || !crate::plugin_paths::path_within_root(&abs_root, &abs_target) {
        return Err(anyhow!("refuse to remove path outside plugin package state root"));
    }
    let result = match std::fs::symlink_metadata(&abs_target) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
        Ok(info) if info.is_dir() => std::fs::remove_dir_all(&abs_target),
        Ok(_) => std::fs::remove_file(&abs_target),
    };
    result.map_err(|err| path_error("unlinkat", &abs_target, err))
}

#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
