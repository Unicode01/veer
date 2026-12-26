//! Port of internal/app/plugin_package_cli.go: `veer plugin ...`, the
//! dispatcher of every plugin subcommand (`run_plugin_package_cli`, which
//! the binary's main calls), and `pack`, `keygen`, `sign` and `verify`.
//!
//! `pack` writes a deterministic `.tar.gz` byte for byte as Go does (Go's
//! deflate and tar header encoding, goarchive.rs), so the archive digest
//! of a source is the same whichever implementation packed it. Keys are
//! Go's: PKCS#8 PEM private keys (the seed, 0600) and base64 public keys.

use std::io::{Read, Write};

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::flag::{FlagSet, ParseError};
use veer_gocompat::json::{self, GoValue};

use crate::config::go_trim_space;
use crate::model::{Config, LoadedPlugin, PluginPackageCLIArchiveInfo, PluginPackageSignatureFile};
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_join};
use crate::plugin_package_archive::extract_plugin_package_archive;
use crate::plugin_package_container::{
    extract_plugin_package_container, is_plugin_package_container, write_plugin_package_container, PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME,
    PLUGIN_PACKAGE_MAX_CONTAINER_BYTES, PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION,
};
use crate::plugin_package_stage::{path_base, register_plugin_package_candidate};
use crate::plugin_package_trust::{decode_plugin_package_signature, decode_plugin_trust_public_key, ed25519_verify, hex_decode, hex_encode, plugin_trust_key_id};
use crate::plugin_package_types::{
    PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES, PLUGIN_PACKAGE_MAX_ENTRIES, PLUGIN_PACKAGE_MAX_ENTRY_BYTES, PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES,
    PLUGIN_PACKAGE_SIGNATURE_DOMAIN,
};
use crate::plugin_runtime::{PLUGIN_SANDBOX_LEVEL_NONE, PLUGIN_STATUS_ACTIVE};

pub mod goarchive;
pub mod keys;

/// Go `pluginPackageCLIKeyMaxBytes`.
pub const PLUGIN_PACKAGE_CLI_KEY_MAX_BYTES: i64 = 64 << 10;

/// The parse step every subcommand shares: `Ok(false)` after `-h`
/// (Go returns nil), the flag error otherwise.
pub(crate) fn parse_flags(flags: &mut FlagSet, args: &[String], stderr: &mut dyn Write) -> Result<bool> {
    match flags.parse(args, stderr) {
        Ok(()) => Ok(true),
        Err(ParseError::Help) => Ok(false),
        Err(ParseError::Invalid(message)) => Err(anyhow!("{message}")),
    }
}

/// Go `runPluginPackageCLI`: `(handled, error)`; `handled` is false when
/// `args` is not a plugin command.
pub fn run_plugin_package_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    if args.first().map(String::as_str) != Some("plugin") {
        return (false, Ok(()));
    }
    if args.len() < 2 {
        write_plugin_package_cli_usage(stderr);
        return (true, Err(anyhow!("plugin subcommand is required")));
    }
    let rest = &args[2..];
    let result = match args[1].as_str() {
        "init" => crate::plugin_developer_cli::run_plugin_init_cli(rest, stdout, stderr),
        "lint" => crate::plugin_developer_cli::run_plugin_lint_cli(rest, stdout, stderr, false),
        "test" => crate::plugin_developer_cli::run_plugin_lint_cli(rest, stdout, stderr, true),
        "contract" => crate::plugin_developer_cli::run_plugin_contract_cli(rest, stdout, stderr),
        "build" => crate::plugin_developer_cli::run_plugin_build_cli(rest, stdout, stderr),
        "pack" => run_plugin_package_pack_cli(rest, stdout, stderr),
        "backup" => crate::plugin_state_backup::run_plugin_state_backup_cli(rest, stdout, stderr),
        "restore" => crate::plugin_state_restore::run_plugin_state_restore_cli(rest, stdout, stderr),
        "keygen" => run_plugin_package_keygen_cli(rest, stdout, stderr),
        "sign" => run_plugin_package_sign_cli(rest, stdout, stderr),
        "verify" => run_plugin_package_verify_cli(rest, stdout, stderr),
        "repository" => crate::plugin_repository_cli::run_plugin_repository_cli(rest, stdout, stderr),
        "preflight" => crate::plugin_preflight::run_plugin_preflight_cli(rest, stdout, stderr),
        sub if crate::api_cli::PLUGIN_API_COMMANDS.contains(&sub) || crate::api_cli::PLUGIN_INSTALL_COMMANDS.contains(&sub) => crate::api_cli::run_plugin_api_cli(sub, rest, stdout),
        "help" | "-h" | "--help" => {
            write_plugin_package_cli_usage(stdout);
            Ok(())
        }
        other => {
            write_plugin_package_cli_usage(stderr);
            Err(anyhow!("unknown plugin subcommand {}", veer_gocompat::fmt::quote(other)))
        }
    };
    (true, result)
}

/// Go `writePluginPackageCLIUsage`'s text; [`write_plugin_package_cli_usage`]
/// adds the commands that go through the daemon.
pub const PLUGIN_PACKAGE_CLI_USAGE: &str = concat!(
            "Veer plugin tools:\n",
            "  veer plugin init --id ID [--name NAME] [--kind control|pipeline|ui] [--directory DIR]\n",
            "  veer plugin lint --source DIR [--format json|text]\n",
            "  veer plugin test --source DIR [--format json|text]\n",
            "  veer plugin contract [--check FILE | --output FILE | --types-output FILE] [--force]\n",
            "  veer plugin build --source DIR [--architectures amd64,arm64,arm] [--output-dir build]\n",
            "  veer plugin pack --source DIR [--output FILE]\n",
            "  veer plugin backup --output FILE [--database FILE] [--plugins-dir DIR]\n",
            "  veer plugin restore (--archive FILE | --status | --retry | --cancel) [--database FILE] [--plugins-dir DIR]\n",
            "  veer plugin keygen --private-key FILE --public-key FILE\n",
            "  veer plugin sign --archive FILE --private-key FILE [--output FILE]\n",
            "  veer plugin verify --package FILE --public-key FILE\n",
            "  veer plugin repository init|add|revoke|publish|rotate-key|status [options]\n",
            "  veer plugin preflight [--json] [--install-dir DIR] [--config FILE]\n",
            "\n",
            "backup and restore default to ./forward.db and ./plugins; when the current\n",
            "directory has no forward.db they use the Veer install beside this binary and its plugins_dir.\n",
            "preflight tells, before an upgrade, which installed plugins this binary cannot run\n",
            "(old JavaScript plugins, no library for this host, no plugin worker); it changes nothing.\n",
);

/// The `veer plugin` usage: Go's text, then the commands that go through the
/// daemon. Plugins are installed, updated, rolled back and removed only
/// here: the panel and the network API use and control installed plugins.
pub fn plugin_cli_usage() -> String {
    format!(
        "{PLUGIN_PACKAGE_CLI_USAGE}\nWith the daemon running (as root on the host, through its local API socket;\n--install-dir DIR, --socket PATH and --json apply to all of them):\n{}{}",
        crate::api_cli::PLUGIN_API_USAGE,
        crate::api_cli::PLUGIN_INSTALL_USAGE
    )
}

/// `veer plugin ...` of a build without a plugin host: the commands that go
/// through the daemon.
pub fn run_linked_plugin_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    if args.first().map(String::as_str) != Some("plugin") {
        return (false, Ok(()));
    }
    let usage = |w: &mut dyn Write| {
        let _ = write!(w, "Veer plugin tools (as root on the host, through the daemon's local API socket;\n--install-dir DIR, --socket PATH and --json apply to all of them):\n{}", crate::api_cli::PLUGIN_API_USAGE);
    };
    let result = match args.get(1).map(String::as_str) {
        Some(sub) if crate::api_cli::PLUGIN_API_COMMANDS.contains(&sub) => crate::api_cli::run_plugin_api_cli(sub, &args[2..], stdout),
        Some("help" | "-h" | "--help") => {
            usage(stdout);
            Ok(())
        }
        Some(other) => {
            usage(stderr);
            Err(anyhow!("plugin subcommand {}: {}", veer_gocompat::fmt::quote(other), crate::edition::NO_PLUGIN_HOST))
        }
        None => {
            usage(stderr);
            Err(anyhow!("plugin subcommand is required"))
        }
    };
    (true, result)
}

/// Go `writePluginPackageCLIUsage`, with the daemon commands.
pub fn write_plugin_package_cli_usage(w: &mut dyn Write) {
    let _ = w.write_all(plugin_cli_usage().as_bytes());
}

/// Go `runPluginPackagePackCLI`.
pub fn run_plugin_package_pack_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin pack");
    flags.string("source", "", "plugin source directory");
    flags.string("output", "", "output .tar.gz path");
    flags.bool("force", false, "replace an existing regular output file");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let source = flags.get_string("source");
    if flags.narg() != 0 || go_trim_space(&source).is_empty() {
        return Err(anyhow!("plugin pack requires --source and no positional arguments"));
    }
    let plugin = validate_plugin_package_source(&source)?;
    let mut target = go_trim_space(&flags.get_string("output")).to_string();
    if target.is_empty() {
        target = format!("{}-{}.tar.gz", plugin.id(), plugin.version());
    }
    let info = pack_plugin_directory(&plugin, &target, flags.get_bool("force"))?;
    write_plugin_package_cli_json(stdout, &info)
}

fn object(entries: Vec<(&str, GoValue)>) -> GoValue {
    GoValue::Object(entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn string(value: &str) -> GoValue {
    GoValue::String(value.to_string())
}

/// Go `runPluginPackageKeygenCLI`.
pub fn run_plugin_package_keygen_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin keygen");
    flags.string("private-key", "", "new PKCS#8 private key path");
    flags.string("public-key", "", "new base64 public key path");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let private_path = flags.get_string("private-key");
    let public_path = flags.get_string("public-key");
    if flags.narg() != 0 || go_trim_space(&private_path).is_empty() || go_trim_space(&public_path).is_empty() {
        return Err(anyhow!("plugin keygen requires --private-key and --public-key"));
    }
    let (seed, public_key) = generate_ed25519_key()?;
    let private_pem = keys::pem_encode("PRIVATE KEY", &keys::marshal_pkcs8_ed25519(&seed));
    let public_data = format!("{}\n", veer_gocompat::base64::encode_to_string(&public_key));
    write_plugin_cli_file_exclusive(&private_path, &private_pem, 0o600).map_err(|err| anyhow!("write private key: {err:#}"))?;
    if let Err(err) = write_plugin_cli_file_exclusive(&public_path, public_data.as_bytes(), 0o644) {
        let _ = std::fs::remove_file(&private_path);
        return Err(anyhow!("write public key: {err:#}"));
    }
    write_plugin_package_cli_json(
        stdout,
        &object(vec![
            ("signer_id", string(&plugin_trust_key_id(&public_key))),
            ("public_key", string(go_trim_space(&public_data))),
            ("private_key_file", string(&private_path)),
            ("public_key_file", string(&public_path)),
        ]),
    )
}

/// Go `ed25519.GenerateKey(rand.Reader)`: a random seed and its public key.
pub fn generate_ed25519_key() -> Result<([u8; 32], Vec<u8>)> {
    let mut seed = [0u8; 32];
    #[cfg(test)]
    let queued = test_seeds::next();
    #[cfg(not(test))]
    let queued: Option<[u8; 32]> = None;
    match queued {
        Some(queued) => seed = queued,
        None => crate::plugin_control_runtime::pending::fill_random(&mut seed)?,
    }
    let public_key = ed25519_public_key(&seed)?;
    Ok((seed, public_key))
}

/// The per-thread key seeds of the CLI tests: the next generated keys use
/// them in order (Go's fixture replaces crypto/rand's Reader the same way).
#[cfg(test)]
pub mod test_seeds {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    thread_local! {
        static SEEDS: RefCell<VecDeque<[u8; 32]>> = const { RefCell::new(VecDeque::new()) };
    }

    pub fn set(seeds: Vec<[u8; 32]>) {
        SEEDS.with(|cell| *cell.borrow_mut() = seeds.into());
    }

    pub fn next() -> Option<[u8; 32]> {
        SEEDS.with(|cell| cell.borrow_mut().pop_front())
    }
}

/// The public key of an Ed25519 seed.
pub fn ed25519_public_key(seed: &[u8; 32]) -> Result<Vec<u8>> {
    use ring::signature::KeyPair;
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| anyhow!("invalid Ed25519 seed"))?;
    Ok(pair.public_key().as_ref().to_vec())
}

/// Go `ed25519.Sign` with a private key's seed.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> Result<Vec<u8>> {
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| anyhow!("invalid Ed25519 seed"))?;
    Ok(pair.sign(message).as_ref().to_vec())
}

/// Go `runPluginPackageSignCLI`.
pub fn run_plugin_package_sign_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin sign");
    flags.string("archive", "", "plugin .tar.gz archive");
    flags.string("private-key", "", "Ed25519 private key path");
    flags.string("output", "", "signed .veerpkg output path");
    flags.bool("force", false, "replace an existing regular output file");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let archive_path = flags.get_string("archive");
    let private_path = flags.get_string("private-key");
    if flags.narg() != 0 || go_trim_space(&archive_path).is_empty() || go_trim_space(&private_path).is_empty() {
        return Err(anyhow!("plugin sign requires --archive and --private-key"));
    }
    let archive = inspect_plugin_package_archive(&archive_path)?;
    let private_key = load_plugin_package_private_key(&private_path)?;
    let seed: [u8; 32] = private_key[..32].try_into().expect("64-byte key");
    let public_key = private_key[32..].to_vec();
    let public_key_text = veer_gocompat::base64::encode_to_string(&public_key);
    let digest_bytes = hex_decode(&archive.archive_sha256).unwrap_or_default();
    let mut message = PLUGIN_PACKAGE_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&digest_bytes);
    let signature = ed25519_sign(&seed, &message)?;
    let metadata = PluginPackageSignatureFile {
        version: PLUGIN_PACKAGE_SIGNATURE_FILE_VERSION,
        signer_id: plugin_trust_key_id(&public_key),
        public_key: public_key_text.clone(),
        archive_sha256: archive.archive_sha256.clone(),
        signature: veer_gocompat::base64::encode_to_string(&signature),
        created_at: crate::plugin_repository_tuf::now_utc().format(veer_gocompat::time::RFC3339_NANO),
    };
    let mut target = go_trim_space(&flags.get_string("output")).to_string();
    if target.is_empty() {
        target = default_signed_plugin_package_path(&archive.archive);
    }
    let target = filepath_abs(&target)?;
    if !veer_gocompat::strings::equal_fold(go_filepath_ext(&target), ".veerpkg") {
        return Err(anyhow!("signed plugin package output must use the .veerpkg extension"));
    }
    let container_bytes = write_plugin_package_container(&archive.archive, &target, &metadata, flags.get_bool("force"))?;
    write_plugin_package_cli_json(
        stdout,
        &object(vec![
            ("plugin_id", string(&archive.plugin_id)),
            ("version", string(&archive.version)),
            ("archive_sha256", string(&archive.archive_sha256)),
            ("signer_id", string(&metadata.signer_id)),
            ("public_key", string(&public_key_text)),
            ("package", string(&target)),
            ("bytes", GoValue::Int(container_bytes)),
        ]),
    )
}

/// Go `filepath.Ext` (the platform's separators).
fn go_filepath_ext(path: &str) -> &str {
    let base_start = path.rfind(|c| c == '/' || (cfg!(windows) && c == '\\')).map(|i| i + 1).unwrap_or(0);
    match path[base_start..].rfind('.') {
        Some(i) => &path[base_start + i..],
        None => "",
    }
}

/// Go `runPluginPackageVerifyCLI`.
pub fn run_plugin_package_verify_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin verify");
    flags.string("package", "", "signed .veerpkg package");
    flags.string("public-key", "", "trusted Ed25519 public key path");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let package_path = flags.get_string("package");
    let public_path = flags.get_string("public-key");
    if flags.narg() != 0 || go_trim_space(&package_path).is_empty() || go_trim_space(&public_path).is_empty() {
        return Err(anyhow!("plugin verify requires --package and --public-key"));
    }
    let (abs_package, _, package_info) = read_plugin_cli_regular_file(&package_path, PLUGIN_PACKAGE_MAX_CONTAINER_BYTES)?;
    if !is_plugin_package_container(&abs_package)? {
        return Err(anyhow!("plugin verify requires a signed .veerpkg package"));
    }
    let temp_root = TempDir::new("veer-plugin-signed-verify-*")?;
    let archive_path = filepath_join(&temp_root.path, PLUGIN_PACKAGE_CONTAINER_ARCHIVE_NAME);
    let (archive_digest, candidate) = extract_plugin_package_container(&abs_package, &archive_path)?;
    let archive = inspect_plugin_package_archive(&archive_path)?;
    if archive.archive_sha256 != archive_digest {
        return Err(anyhow!("signed plugin package payload changed during validation"));
    }
    let public_key = load_plugin_package_public_key(&public_path)?;
    let package_public_key = decode_plugin_trust_public_key(&candidate.public_key).map_err(|err| anyhow!("signed plugin package public key: {err:#}"))?;
    if plugin_trust_key_id(&public_key) != candidate.signer_id || public_key != package_public_key {
        return Err(anyhow!("plugin package signer id does not match the trusted public key"));
    }
    let signature = decode_plugin_package_signature(&candidate.signature)?;
    let mut message = PLUGIN_PACKAGE_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&hex_decode(&archive_digest).unwrap_or_default());
    if !ed25519_verify(&public_key, &message, &signature) {
        return Err(anyhow!("plugin package signature verification failed"));
    }
    write_plugin_package_cli_json(
        stdout,
        &object(vec![
            ("verified", GoValue::Bool(true)),
            ("plugin_id", string(&archive.plugin_id)),
            ("version", string(&archive.version)),
            ("archive_sha256", string(&archive.archive_sha256)),
            ("signer_id", string(&candidate.signer_id)),
            ("package", string(&abs_package)),
            ("bytes", GoValue::Int(package_info.len() as i64)),
        ]),
    )
}

/// Go `defaultSignedPluginPackagePath`.
pub fn default_signed_plugin_package_path(archive_path: &str) -> String {
    let lower = veer_gocompat::strings::to_lower(archive_path);
    if lower.ends_with(".tar.gz") {
        format!("{}.veerpkg", &archive_path[..archive_path.len() - ".tar.gz".len()])
    } else if lower.ends_with(".tgz") {
        format!("{}.veerpkg", &archive_path[..archive_path.len() - ".tgz".len()])
    } else {
        format!("{archive_path}.veerpkg")
    }
}

/// Go `validatePluginPackageSource`: a real directory holding an active
/// plugin, registered as a package candidate would be.
pub fn validate_plugin_package_source(source: &str) -> Result<LoadedPlugin> {
    let abs_source = filepath_abs(source)?;
    let info = std::fs::symlink_metadata(&abs_source).map_err(|err| crate::plugin_package_trust::path_error("lstat", &abs_source, err))?;
    if info.file_type().is_symlink() || !info.is_dir() {
        return Err(anyhow!("plugin source must be a regular directory"));
    }
    let plugin = crate::plugin_runtime::load_plugin_from_dir(&abs_source, &path_base(&abs_source))?;
    if plugin.status != PLUGIN_STATUS_ACTIVE {
        return Err(anyhow!("plugin source is invalid: {}", plugin.error));
    }
    let cfg = Config { plugins_min_sandbox_level: PLUGIN_SANDBOX_LEVEL_NONE.to_string(), ..Default::default() };
    register_plugin_package_candidate(plugin, Some(&cfg))
}

/// A file or directory of the source walk.
struct PackEntry {
    path: String,
    rel: String,
    is_dir: bool,
    size: i64,
}

/// Go `filepath.Walk` of the plugin source with pack's checks.
fn walk_plugin_source(abs_source: &str, entries: &mut Vec<PackEntry>, total_bytes: &mut i64) -> Result<()> {
    let native = std::fs::metadata(filepath_join(abs_source, "Cargo.toml")).is_ok();
    fn walk(abs_source: &str, dir: &str, native: bool, entries: &mut Vec<PackEntry>, total_bytes: &mut i64) -> Result<()> {
        let mut names: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|err| crate::plugin_package_trust::path_error("open", dir, err))? {
            let entry = entry.map_err(|err| crate::plugin_package_trust::path_error("readdirent", dir, err))?;
            names.push(entry.file_name().to_string_lossy().into_owned());
        }
        names.sort();
        for name in names {
            let current = filepath_join(dir, &name);
            let info = std::fs::symlink_metadata(&current).map_err(|err| crate::plugin_package_trust::path_error("lstat", &current, err))?;
            if dir == abs_source && native && matches!(name.as_str(), "src" | "target" | "Cargo.toml" | "Cargo.lock") {
                continue;
            }
            if info.file_type().is_symlink() {
                return Err(anyhow!("plugin source contains symbolic link {current}"));
            }
            if !info.is_dir() && !info.is_file() {
                return Err(anyhow!("plugin source contains unsupported file {current}"));
            }
            let rel = relative_slash_path(abs_source, &current);
            if entries.len() + 2 > PLUGIN_PACKAGE_MAX_ENTRIES {
                return Err(anyhow!("plugin package contains more than {PLUGIN_PACKAGE_MAX_ENTRIES} entries"));
            }
            let size = info.len() as i64;
            if info.is_file() {
                if size > PLUGIN_PACKAGE_MAX_ENTRY_BYTES {
                    return Err(anyhow!("plugin source entry {rel} exceeds {PLUGIN_PACKAGE_MAX_ENTRY_BYTES} bytes"));
                }
                if *total_bytes > PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES - size {
                    return Err(anyhow!("plugin source exceeds {PLUGIN_PACKAGE_MAX_EXTRACTED_BYTES} bytes"));
                }
                *total_bytes += size;
            }
            entries.push(PackEntry { path: current.clone(), rel, is_dir: info.is_dir(), size });
            if info.is_dir() {
                walk(abs_source, &current, native, entries, total_bytes)?;
            }
        }
        Ok(())
    }
    walk(abs_source, abs_source, native, entries, total_bytes)
}

/// Go `filepath.ToSlash(filepath.Rel(root, path))` for a path under root.
fn relative_slash_path(root: &str, path: &str) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    let rel = rel.trim_start_matches(['/', '\\']);
    if cfg!(windows) {
        rel.replace('\\', "/")
    } else {
        rel.to_string()
    }
}

/// Go `packPluginDirectory`: the deterministic package archive of a
/// validated source (entries sorted, a native plugin's crate left out),
/// re-inspected before it replaces `output`.
pub fn pack_plugin_directory(plugin: &LoadedPlugin, output: &str, force: bool) -> Result<PluginPackageCLIArchiveInfo> {
    let abs_source = filepath_abs(&plugin.root_dir)?;
    let abs_output = filepath_abs(output)?;
    if crate::plugin_paths::path_within_root(&abs_source, &abs_output) {
        return Err(anyhow!("plugin package output must be outside the source directory"));
    }
    let mut entries: Vec<PackEntry> = Vec::new();
    let mut total_bytes: i64 = 0;
    walk_plugin_source(&abs_source, &mut entries, &mut total_bytes)?;
    entries.sort_by(|a, b| a.rel.cmp(&b.rel));
    let output_dir = parent_dir(&abs_output);
    veer_gocompat::os::mkdir_all(&output_dir, 0o755).map_err(anyhow::Error::new)?;
    let (temp, temp_path) = veer_gocompat::os::create_temp(&output_dir, ".veer-plugin-package-*").map_err(anyhow::Error::new)?;
    let guard = RemoveOnDrop(Some(temp_path.clone()));
    let mut hasher = Sha256::new();
    {
        let sink = HashingWriter { file: temp, hasher: &mut hasher };
        let mut gzip = goarchive::GoGzipWriter::new(sink);
        let io = |err: std::io::Error| anyhow!("{}", veer_gocompat::os::io_text(&err));
        gzip.write_all(&goarchive::go_tar_header(&format!("{}/", plugin.id()), true, 0)).map_err(io)?;
        let mut buffer = vec![0u8; 32 * 1024];
        for entry in &entries {
            let name = format!("{}/{}", plugin.id(), entry.rel);
            if entry.is_dir {
                gzip.write_all(&goarchive::go_tar_header(&format!("{name}/"), true, 0)).map_err(io)?;
                continue;
            }
            gzip.write_all(&goarchive::go_tar_header(&name, false, entry.size)).map_err(io)?;
            let mut file = std::fs::File::open(&entry.path).map_err(|err| crate::plugin_package_trust::path_error("open", &entry.path, err))?;
            // Go `io.CopyN` through a 32 KiB buffer.
            let mut remaining = entry.size;
            while remaining > 0 {
                let want = (remaining as usize).min(buffer.len());
                let n = file.read(&mut buffer[..want]).map_err(|err| anyhow!("{}", veer_gocompat::os::path_error("read", &entry.path, &err)))?;
                if n == 0 {
                    return Err(anyhow!("EOF"));
                }
                gzip.write_all(&buffer[..n]).map_err(io)?;
                remaining -= n as i64;
            }
            gzip.write_all(&goarchive::go_tar_padding(entry.size)).map_err(io)?;
        }
        gzip.write_all(&goarchive::go_tar_trailer()).map_err(io)?;
        let sink = gzip.finish().map_err(io)?;
        sink.file.sync_all().map_err(|err| crate::plugin_package_trust::path_error("sync", &temp_path, err))?;
    }
    let info = std::fs::metadata(&temp_path).map_err(|err| crate::plugin_package_trust::path_error("stat", &temp_path, err))?;
    if info.len() == 0 || info.len() as i64 > PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES {
        return Err(anyhow!("plugin package archive exceeds {PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES} bytes"));
    }
    let inspected = inspect_plugin_package_archive(&temp_path).map_err(|err| anyhow!("verify packed plugin: {err:#}"))?;
    if inspected.plugin_id != plugin.id() || inspected.version != plugin.version() {
        return Err(anyhow!("packed plugin identity changed during validation"));
    }
    match std::fs::symlink_metadata(&abs_output) {
        Ok(existing) => {
            if !force || existing.file_type().is_symlink() || !existing.is_file() {
                return Err(anyhow!("plugin package output already exists"));
            }
            std::fs::remove_file(&abs_output).map_err(|err| crate::plugin_package_trust::path_error("remove", &abs_output, err))?;
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(crate::plugin_package_trust::path_error("lstat", &abs_output, err)),
    }
    crate::plugin_package_trust::rename(&temp_path, &abs_output)?;
    guard.disarm();
    Ok(PluginPackageCLIArchiveInfo {
        plugin_id: plugin.id().to_string(),
        version: plugin.version().to_string(),
        archive: abs_output,
        archive_sha256: hex_encode(&hasher.finalize()),
        bytes: info.len() as i64,
    })
}

fn parent_dir(path: &str) -> String {
    std::path::Path::new(path).parent().map(|dir| dir.to_string_lossy().into_owned()).filter(|dir| !dir.is_empty()).unwrap_or_else(|| ".".to_string())
}

/// Go `io.MultiWriter(temp, hash)`.
struct HashingWriter<'h> {
    file: std::fs::File,
    hasher: &'h mut Sha256,
}

impl Write for HashingWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file.write_all(buf)?;
        self.hasher.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

/// Removes a temporary file unless disarmed (Go's deferred cleanup).
struct RemoveOnDrop(Option<String>);

impl RemoveOnDrop {
    fn disarm(mut self) {
        self.0 = None;
    }
}

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Go `os.MkdirTemp("", pattern)` with a deferred `os.RemoveAll`.
pub struct TempDir {
    pub path: String,
}

impl TempDir {
    pub fn new(pattern: &str) -> Result<TempDir> {
        let base = std::env::temp_dir().to_string_lossy().into_owned();
        let path = veer_gocompat::os::mkdir_temp(&base, pattern).map_err(anyhow::Error::new)?;
        Ok(TempDir { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// Go `inspectPluginPackageArchive`: the package's identity and digest,
/// after extracting and validating it in a temporary directory.
pub fn inspect_plugin_package_archive(archive_path: &str) -> Result<PluginPackageCLIArchiveInfo> {
    let (abs_archive, data, info) = read_plugin_cli_regular_file(archive_path, PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES)?;
    let digest = hex_encode(&Sha256::digest(&data));
    let temp_root = TempDir::new("veer-plugin-verify-*")?;
    let plugin_root = extract_plugin_package_archive(&abs_archive, &temp_root.path)?;
    let plugin = validate_plugin_package_source(&plugin_root)?;
    if path_base(&plugin_root) != plugin.id() {
        return Err(anyhow!(
            "plugin package directory {} does not match manifest id {}",
            veer_gocompat::fmt::quote(&path_base(&plugin_root)),
            veer_gocompat::fmt::quote(plugin.id())
        ));
    }
    Ok(PluginPackageCLIArchiveInfo { plugin_id: plugin.id().to_string(), version: plugin.version().to_string(), archive: abs_archive, archive_sha256: digest, bytes: info.len() as i64 })
}

/// Go `loadPluginPackagePrivateKey`: Go's `ed25519.PrivateKey` (seed and
/// public key) from a PKCS#8 PEM, or a base64/hex seed or private key.
pub fn load_plugin_package_private_key(path: &str) -> Result<[u8; 64]> {
    let (_, data, info) = read_plugin_cli_regular_file(path, PLUGIN_PACKAGE_CLI_KEY_MAX_BYTES)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if info.permissions().mode() & 0o077 != 0 {
            return Err(anyhow!("Ed25519 private key permissions must not grant group or other access"));
        }
    }
    #[cfg(not(unix))]
    let _ = &info;
    if let (Some(block), _) = keys::pem_decode(&data) {
        let seed = keys::parse_pkcs8_ed25519(&block.bytes).map_err(|err| anyhow!("parse Ed25519 private key: {err:#}"))?;
        let Some(seed) = seed else {
            return Err(anyhow!("private key is not Ed25519"));
        };
        return private_key_from_seed(&seed);
    }
    let raw = decode_plugin_package_key_data(go_trim_space(&String::from_utf8_lossy(&data))).map_err(|err| anyhow!("decode Ed25519 private key: {err:#}"))?;
    if raw.len() == 32 {
        return private_key_from_seed(raw[..].try_into().expect("32 bytes"));
    }
    if raw.len() != 64 {
        return Err(anyhow!("Ed25519 private key must be a 32-byte seed or 64-byte private key"));
    }
    let derived = private_key_from_seed(raw[..32].try_into().expect("32 bytes"))?;
    if derived[..] != raw[..] {
        return Err(anyhow!("Ed25519 private key failed integrity validation"));
    }
    Ok(derived)
}

/// Go `ed25519.NewKeyFromSeed`.
pub fn private_key_from_seed(seed: &[u8; 32]) -> Result<[u8; 64]> {
    let public_key = ed25519_public_key(seed)?;
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(seed);
    key[32..].copy_from_slice(&public_key);
    Ok(key)
}

/// Go `loadPluginPackagePublicKey`: a PKIX PEM or base64/hex key.
pub fn load_plugin_package_public_key(path: &str) -> Result<Vec<u8>> {
    let (_, data, _) = read_plugin_cli_regular_file(path, PLUGIN_PACKAGE_CLI_KEY_MAX_BYTES)?;
    if let (Some(block), _) = keys::pem_decode(&data) {
        let key = keys::parse_pkix_ed25519(&block.bytes).map_err(|err| anyhow!("parse Ed25519 public key: {err:#}"))?;
        return key.ok_or_else(|| anyhow!("public key is not Ed25519"));
    }
    decode_plugin_trust_public_key(go_trim_space(&String::from_utf8_lossy(&data)))
}

/// Go `decodePluginPackageKeyData`: base64, raw base64, then hex.
pub fn decode_plugin_package_key_data(value: &str) -> Result<Vec<u8>> {
    if let Ok(raw) = veer_gocompat::base64::decode_string(value) {
        return Ok(raw);
    }
    if !value.contains('=') && value.len() % 4 != 1 {
        let padded = format!("{value}{}", "=".repeat((4 - value.len() % 4) % 4));
        let clean: String = padded.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        if let Ok(raw) = veer_gocompat::base64::decode_string(&clean) {
            return Ok(raw);
        }
    }
    if let Some(raw) = hex_decode(value) {
        return Ok(raw);
    }
    Err(anyhow!("key must be PKCS#8 PEM, base64, or hexadecimal"))
}

/// Go `readPluginCLIRegularFile`: the absolute path, data and metadata of
/// a non-empty regular file of at most `max_bytes` (not a symlink).
pub fn read_plugin_cli_regular_file(path: &str, max_bytes: i64) -> Result<(String, Vec<u8>, std::fs::Metadata)> {
    let abs = filepath_abs(path)?;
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

/// Go `writePluginCLIFileExclusive`: a new file (never replaced) with
/// `mode`, synced.
pub fn write_plugin_cli_file_exclusive(path: &str, data: &[u8], mode: u32) -> Result<()> {
    let abs = filepath_abs(path)?;
    veer_gocompat::os::mkdir_all(&parent_dir(&abs), 0o755).map_err(anyhow::Error::new)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    let mut file = options.open(&abs).map_err(|err| crate::plugin_package_trust::path_error("open", &abs, err))?;
    let written = file.write_all(data).map_err(|err| crate::plugin_package_trust::path_error("write", &abs, err));
    let synced = file.sync_all().map_err(|err| crate::plugin_package_trust::path_error("sync", &abs, err));
    drop(file);
    if let Err(err) = written.and(synced) {
        let _ = std::fs::remove_file(&abs);
        return Err(err);
    }
    crate::plugin_package_trust::chmod(&abs, mode)
}

/// Go `writePluginPackageCLIJSON`: `json.Encoder` with a two-space indent.
pub fn write_plugin_package_cli_json<T: json::Marshal + ?Sized>(w: &mut dyn Write, value: &T) -> Result<()> {
    let mut data = json::marshal_indent(value, "", "  ").map_err(|err| anyhow!("{err}"))?;
    data.push(b'\n');
    w.write_all(&data)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
