//! Port of internal/app/plugin_repository_cli.go: `veer plugin
//! repository ...`, the publisher side of a TUF plugin repository.
//!
//! A workspace holds the private state (`repository.json`, one Ed25519 key
//! per top-level role and version under `keys/`, every root version under
//! `roots/`, the packages under `packages/<channel>/<id>/<version>/`) and
//! the public tree to serve (`public/metadata/`, `public/targets/`).
//! Publishing builds the next public tree beside the active one and swaps
//! it in through a journal (`publish.json`); a key rotation commits a new
//! root through its own journal (`rotation.json`). Both recover at the next
//! command. Expiries: root 365 days, targets 30, snapshot 7, timestamp 1.
//!
//! Every metadata file is go-tuf's encoding of the same content (see
//! plugin_repository_tuf.rs): given the same keys, versions and clock, a
//! public tree published here is byte for byte the one Go publishes. Root
//! files written by a rotation are the journal's `root` value as Go stores
//! it (re-indented inside the journal), as in Go.

use std::io::Write;

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::json::{GoMap, GoSlice, GoValue, RawJson};
use veer_gocompat::time::{GoDuration, GoTime, RFC3339_NANO};

use crate::config::go_trim_space;
use crate::model::{
    LoadedPlugin, PluginPackageCLIArchiveInfo, PluginRepositoryPublisherJournal, PluginRepositoryPublisherRotationJournal,
    PluginRepositoryPublisherState, PluginRepositoryPublisherTarget, PluginRepositoryTarget, PluginRepositoryTargetMetadata,
};
use crate::plugin_compatibility::normalize_plugin_semantic_version;
use crate::plugin_compatibility::semver::Version;
use crate::plugin_control_runtime::pending::{filepath_abs, filepath_join};
use crate::plugin_package_archive::{extract_plugin_package_archive, remove_plugin_package_managed_path};
use crate::plugin_package_cli::{
    keys, load_plugin_package_private_key, parse_flags, read_plugin_cli_regular_file, validate_plugin_package_source, write_plugin_package_cli_json, TempDir,
};
use crate::plugin_package_stage::{clone_plugin_compatibility, path_base, validate_plugin_package_id};
use crate::plugin_package_trust::{hex_encode, new_plugin_package_id, path_error, plugin_package_error_is_not_exist, write_plugin_package_json_atomic};
use crate::plugin_package_types::PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES;
use crate::plugin_repository::{
    deep_equal_compatibility, deep_equal_conflicts, deep_equal_dependencies, normalize_plugin_repository_channel, read_plugin_repository_json,
    validate_plugin_repository_candidate_stability, validate_plugin_repository_catalog_target, write_plugin_package_file_atomic,
};
use crate::plugin_repository_lock::acquire_plugin_repository_publisher_lock;
use crate::plugin_repository_tuf::{self as tuf, Key, Metadata, MetaFiles, RootType, SignedType, TargetFiles};
use crate::plugin_repository_types::*;

pub const PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION: i64 = 1;
pub const PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE: &str = "repository.json";
pub const PLUGIN_REPOSITORY_PUBLISHER_JOURNAL_FILE: &str = "publish.json";
pub const PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES: i64 = 16 << 20;
pub const PLUGIN_REPOSITORY_PUBLISHER_ROOT_DAYS: i64 = 365;
pub const PLUGIN_REPOSITORY_PUBLISHER_TARGETS_DAYS: i64 = 30;
pub const PLUGIN_REPOSITORY_PUBLISHER_SNAPSHOT_DAYS: i64 = 7;
pub const PLUGIN_REPOSITORY_PUBLISHER_TIMESTAMP_DAYS: i64 = 1;

fn days(n: i64) -> GoDuration {
    GoDuration::from_secs(n * 24 * 60 * 60)
}

fn now() -> GoTime {
    tuf::now_utc()
}

fn object(entries: Vec<(&str, GoValue)>) -> std::collections::BTreeMap<String, GoValue> {
    entries.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

fn string(value: &str) -> GoValue {
    GoValue::String(value.to_string())
}

/// Go `runPluginRepositoryCLI`.
pub fn run_plugin_repository_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let Some(command) = args.first() else {
        write_plugin_repository_cli_usage(stderr);
        return Err(anyhow!("plugin repository subcommand is required"));
    };
    let rest = &args[1..];
    match command.as_str() {
        "init" => run_plugin_repository_init_cli(rest, stdout, stderr),
        "add" => run_plugin_repository_add_cli(rest, stdout, stderr),
        "revoke" => run_plugin_repository_revoke_cli(rest, stdout, stderr),
        "publish" => run_plugin_repository_publish_cli(rest, stdout, stderr),
        "rotate-key" => run_plugin_repository_rotate_key_cli(rest, stdout, stderr),
        "status" => run_plugin_repository_status_cli(rest, stdout, stderr),
        "help" | "-h" | "--help" => {
            write_plugin_repository_cli_usage(stdout);
            Ok(())
        }
        other => {
            write_plugin_repository_cli_usage(stderr);
            Err(anyhow!("unknown plugin repository subcommand {}", veer_gocompat::fmt::quote(other)))
        }
    }
}

/// Go `writePluginRepositoryCLIUsage`.
pub fn write_plugin_repository_cli_usage(w: &mut dyn Write) {
    let _ = w.write_all(
        concat!(
            "Veer TUF plugin repository tools:\n",
            "  veer plugin repository init --directory DIR\n",
            "  veer plugin repository add --directory DIR --archive FILE --channel stable|preview\n",
            "  veer plugin repository revoke --directory DIR --plugin ID --version VERSION --channel CHANNEL --reason TEXT\n",
            "  veer plugin repository publish --directory DIR\n",
            "  veer plugin repository rotate-key --directory DIR --role root|targets|snapshot|timestamp\n",
            "  veer plugin repository status --directory DIR\n",
        )
        .as_bytes(),
    );
}

/// Go `runPluginRepositoryInitCLI`: a new workspace with fresh keys, the
/// first root and the first public tree.
pub fn run_plugin_repository_init_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin repository init");
    flags.string("directory", "", "new private repository workspace");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let directory = flags.get_string("directory");
    if flags.narg() != 0 || go_trim_space(&directory).is_empty() {
        return Err(anyhow!("plugin repository init requires --directory and no positional arguments"));
    }
    let workspace = filepath_abs(&directory)?;
    mkdir_private(&workspace).map_err(|err| anyhow!("create repository workspace: {err:#}"))?;
    let result = (|| -> Result<std::collections::BTreeMap<String, GoValue>> {
        let (_, _lock) = acquire_plugin_repository_publisher_lock(&workspace)?;
        for dir in ["keys", "roots", "packages"] {
            mkdir_private(&filepath_join(&workspace, dir))?;
        }
        let now = now();
        let mut root = tuf::new_root(now.add(days(PLUGIN_REPOSITORY_PUBLISHER_ROOT_DAYS)));
        let mut key_versions = GoMap::new();
        let mut root_key: Option<[u8; 64]> = None;
        for role in plugin_repository_top_level_roles() {
            let (seed, public_key) = crate::plugin_package_cli::generate_ed25519_key()?;
            let key = Key::from_ed25519_public_key(&public_key);
            root.signed.add_key(&key, role)?;
            key_versions.insert(role.to_string(), 1);
            let private_key = crate::plugin_package_cli::private_key_from_seed(&seed)?;
            if role == tuf::ROOT {
                root_key = Some(private_key);
            }
            write_plugin_repository_private_key(&plugin_repository_publisher_key_path(&workspace, role, 1), &private_key)?;
        }
        sign_plugin_repository_metadata(&mut root, &root_key.expect("root key generated"))?;
        root.verify_delegate(tuf::ROOT, &root).map_err(|err| anyhow!("verify initial root metadata: {err:#}"))?;
        let root_bytes = root.to_bytes()?;
        write_plugin_package_file_atomic(&plugin_repository_publisher_root_path(&workspace, 1), &root_bytes, false, 0o600)?;
        let state = PluginRepositoryPublisherState {
            format_version: PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION,
            root_version: 1,
            metadata_version: 0,
            key_versions,
            created_at: now.format(RFC3339_NANO),
            updated_at: now.format(RFC3339_NANO),
            targets: GoSlice::from(Vec::new()),
        };
        write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), &state, false)?;
        let result = publish_plugin_repository_workspace(&workspace)?;
            Ok(result)
    })();
    match result {
        Ok(result) => write_plugin_package_cli_json(stdout, &GoValue::Object(result)),
        Err(err) => {
            let _ = std::fs::remove_dir_all(&workspace);
            Err(err)
        }
    }
}

fn mkdir_private(path: &str) -> Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(|err| path_error("mkdir", path, err))
}

/// Go `runPluginRepositoryAddCLI`: a validated package added as an
/// immutable target of a channel (an identical one is "unchanged").
pub fn run_plugin_repository_add_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin repository add");
    flags.string("directory", "", "private repository workspace");
    flags.string("archive", "", "validated Veer plugin package");
    flags.string("channel", PLUGIN_REPOSITORY_CHANNEL_STABLE, "stable or preview");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let directory = flags.get_string("directory");
    let archive_path = flags.get_string("archive");
    if flags.narg() != 0 || go_trim_space(&directory).is_empty() || go_trim_space(&archive_path).is_empty() {
        return Err(anyhow!("plugin repository add requires --directory, --archive, and no positional arguments"));
    }
    let (_, _lock) = acquire_plugin_repository_publisher_lock(&directory)?;
    let (workspace, mut state) = load_plugin_repository_publisher_workspace(&directory)?;
    let channel = normalize_plugin_repository_channel(&flags.get_string("channel"))?;
    let (archive, plugin, data) = inspect_plugin_repository_publisher_archive(&archive_path)?;
    validate_plugin_repository_candidate_stability(&channel, &plugin.plugin_manifest__stability)?;
    let relative_archive = format!("packages/{channel}/{}/{}/package.tar.gz", plugin.id(), plugin.version());
    let target = PluginRepositoryPublisherTarget {
        plugin_id: plugin.id().to_string(),
        name: plugin.plugin_manifest__name.clone(),
        description: plugin.plugin_manifest__description.clone(),
        version: plugin.version().to_string(),
        channel: channel.clone(),
        stability: plugin.plugin_manifest__stability.clone(),
        compatibility: clone_plugin_compatibility(plugin.plugin_manifest__compatibility.as_deref()),
        dependencies: GoSlice::appended(plugin.plugin_manifest__dependencies.to_vec()),
        conflicts: GoSlice::appended(plugin.plugin_manifest__conflicts.to_vec()),
        archive_path: relative_archive.clone(),
        archive_sha256: archive.archive_sha256.clone(),
        length: archive.bytes,
        revoked: false,
        revocation_reason: String::new(),
    };
    for existing in state.targets.iter() {
        if existing.plugin_id != target.plugin_id || existing.version != target.version || existing.channel != target.channel {
            continue;
        }
        if !deep_equal_publisher_target(existing, &target) {
            return Err(anyhow!("repository already contains immutable target {} {} with different metadata", target.plugin_id, target.version));
        }
        let result = GoValue::Object(object(vec![
            ("status", string("unchanged")),
            ("plugin_id", string(&target.plugin_id)),
            ("version", string(&target.version)),
            ("channel", string(&target.channel)),
        ]));
        return write_plugin_package_cli_json(stdout, &result);
    }
    let destination = filepath_join(&workspace, &from_slash(&relative_archive));
    write_plugin_package_file_atomic(&destination, &data, false, 0o600).map_err(|err| anyhow!("store repository package: {err:#}"))?;
    state.targets.push(target.clone());
    sort_plugin_repository_publisher_targets(state.targets.as_vec_mut());
    state.updated_at = now().format(RFC3339_NANO);
    if let Err(err) = validate_plugin_repository_publisher_state(&workspace, &state)
        .and_then(|()| write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), &state, true))
    {
        let _ = std::fs::remove_file(&destination);
        return Err(err);
    }
    write_plugin_package_cli_json(
        stdout,
        &GoValue::Object(object(vec![
            ("status", string("added")),
            ("plugin_id", string(&target.plugin_id)),
            ("version", string(&target.version)),
            ("channel", string(&target.channel)),
            ("archive_sha256", string(&target.archive_sha256)),
        ])),
    )
}

/// Go `filepath.FromSlash`.
fn from_slash(path: &str) -> String {
    if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.to_string()
    }
}

/// Go `runPluginRepositoryRevokeCLI`: a target marked revoked with an
/// immutable reason (the next publish signs it).
pub fn run_plugin_repository_revoke_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin repository revoke");
    flags.string("directory", "", "private repository workspace");
    flags.string("plugin", "", "plugin id");
    flags.string("version", "", "strict plugin version");
    flags.string("channel", PLUGIN_REPOSITORY_CHANNEL_STABLE, "stable or preview");
    flags.string("reason", "", "security or compatibility revocation reason");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let (directory, plugin_id, version, reason) = (flags.get_string("directory"), flags.get_string("plugin"), flags.get_string("version"), flags.get_string("reason"));
    if flags.narg() != 0 || [&directory, &plugin_id, &version, &reason].iter().any(|value| go_trim_space(value).is_empty()) {
        return Err(anyhow!("plugin repository revoke requires --directory, --plugin, --version, --reason, and no positional arguments"));
    }
    let (_, _lock) = acquire_plugin_repository_publisher_lock(&directory)?;
    let (workspace, mut state) = load_plugin_repository_publisher_workspace(&directory)?;
    let id = go_trim_space(&veer_gocompat::strings::to_lower(&plugin_id)).to_string();
    let normalized_version = match normalize_plugin_semantic_version(&version) {
        Ok(normalized) if normalized == go_trim_space(&version) => normalized,
        _ => return Err(anyhow!("plugin version must be strict SemVer")),
    };
    let channel = normalize_plugin_repository_channel(&flags.get_string("channel"))?;
    let revocation_reason = go_trim_space(&reason).to_string();
    if revocation_reason.len() > 1024 || revocation_reason.contains(['\0', '\r', '\n']) {
        return Err(anyhow!("revocation reason is invalid"));
    }
    let mut found = false;
    for target in state.targets.iter_mut() {
        if target.plugin_id != id || target.version != normalized_version || target.channel != channel {
            continue;
        }
        found = true;
        if target.revoked {
            if target.revocation_reason != revocation_reason {
                return Err(anyhow!("target is already revoked with a different immutable reason"));
            }
            return write_plugin_package_cli_json(
                stdout,
                &GoValue::Object(object(vec![("status", string("unchanged")), ("plugin_id", string(&id)), ("version", string(&normalized_version)), ("channel", string(&channel))])),
            );
        }
        target.revoked = true;
        target.revocation_reason = revocation_reason.clone();
        break;
    }
    if !found {
        return Err(anyhow!("repository target {id} {normalized_version} on {channel} was not found"));
    }
    state.updated_at = now().format(RFC3339_NANO);
    validate_plugin_repository_publisher_state(&workspace, &state)?;
    write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), &state, true)?;
    write_plugin_package_cli_json(
        stdout,
        &GoValue::Object(object(vec![
            ("status", string("revoked")),
            ("plugin_id", string(&id)),
            ("version", string(&normalized_version)),
            ("channel", string(&channel)),
            ("reason", string(&revocation_reason)),
        ])),
    )
}

/// Go `runPluginRepositoryPublishCLI`.
pub fn run_plugin_repository_publish_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin repository publish");
    flags.string("directory", "", "private repository workspace");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let directory = flags.get_string("directory");
    if flags.narg() != 0 || go_trim_space(&directory).is_empty() {
        return Err(anyhow!("plugin repository publish requires --directory and no positional arguments"));
    }
    let (_, _lock) = acquire_plugin_repository_publisher_lock(&directory)?;
    let (workspace, _) = load_plugin_repository_publisher_workspace(&directory)?;
    let result = publish_plugin_repository_workspace(&workspace)?;
    write_plugin_package_cli_json(stdout, &GoValue::Object(result))
}

/// Go `runPluginRepositoryStatusCLI`.
pub fn run_plugin_repository_status_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin repository status");
    flags.string("directory", "", "private repository workspace");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let directory = flags.get_string("directory");
    if flags.narg() != 0 || go_trim_space(&directory).is_empty() {
        return Err(anyhow!("plugin repository status requires --directory and no positional arguments"));
    }
    let (_, _lock) = acquire_plugin_repository_publisher_lock(&directory)?;
    let (workspace, state) = load_plugin_repository_publisher_workspace(&directory)?;
    let public = filepath_join(&workspace, "public");
    write_plugin_package_cli_json(
        stdout,
        &GoValue::Object(object(vec![
            ("workspace", string(&workspace)),
            ("public_directory", string(&public)),
            ("initial_root", string(&filepath_join(&filepath_join(&public, "metadata"), "root.json"))),
            ("root_version", GoValue::Int(state.root_version)),
            ("metadata_version", GoValue::Int(state.metadata_version)),
            ("targets", GoValue::dynamic(state.targets.clone())),
        ])),
    )
}

/// Go `runPluginRepositoryRotateKeyCLI`: a new key for one role in a new
/// root signed by the current root key (and the new key for the root
/// role), committed through the rotation journal, then published.
pub fn run_plugin_repository_rotate_key_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("plugin repository rotate-key");
    flags.string("directory", "", "private repository workspace");
    flags.string("role", "", "root, targets, snapshot, or timestamp");
    if !parse_flags(&mut flags, args, stderr)? {
        return Ok(());
    }
    let directory = flags.get_string("directory");
    let role_value = flags.get_string("role");
    if flags.narg() != 0 || go_trim_space(&directory).is_empty() || go_trim_space(&role_value).is_empty() {
        return Err(anyhow!("plugin repository rotate-key requires --directory, --role, and no positional arguments"));
    }
    let role = go_trim_space(&veer_gocompat::strings::to_lower(&role_value)).to_string();
    if !plugin_repository_top_level_role(&role) {
        return Err(anyhow!("repository role must be root, targets, snapshot, or timestamp"));
    }
    let (_, _lock) = acquire_plugin_repository_publisher_lock(&directory)?;
    let (workspace, mut state) = load_plugin_repository_publisher_workspace(&directory)?;
    let (old_root, old_root_bytes) = load_plugin_repository_publisher_root(&workspace, state.root_version)?;
    old_root.verify_delegate(tuf::ROOT, &old_root).map_err(|err| anyhow!("current root self-verification failed: {err:#}"))?;
    let old_role_key = load_plugin_repository_publisher_role_key(&workspace, &state, &role)?;
    let old_role_key_id = Key::from_ed25519_public_key(&old_role_key[32..]).id()?;
    if !plugin_repository_role_contains_key(&old_root.signed, &role, &old_role_key_id) {
        return Err(anyhow!("current {role} private key does not match root metadata"));
    }
    let (new_seed, public_key) = crate::plugin_package_cli::generate_ed25519_key()?;
    let new_private_key = crate::plugin_package_cli::private_key_from_seed(&new_seed)?;
    let new_metadata_key = Key::from_ed25519_public_key(&public_key);
    let mut new_root = Metadata::<RootType>::from_bytes(&old_root_bytes)?;
    new_root.signed.version = state.root_version + 1;
    new_root.signed.expires = now().add(days(PLUGIN_REPOSITORY_PUBLISHER_ROOT_DAYS));
    new_root.clear_signatures();
    new_root.signed.revoke_key(&old_role_key_id, &role)?;
    new_root.signed.add_key(&new_metadata_key, &role)?;
    if role == tuf::ROOT {
        sign_plugin_repository_metadata(&mut new_root, &old_role_key)?;
        sign_plugin_repository_metadata(&mut new_root, &new_private_key)?;
    } else {
        let root_key = load_plugin_repository_publisher_role_key(&workspace, &state, tuf::ROOT)?;
        sign_plugin_repository_metadata(&mut new_root, &root_key)?;
    }
    old_root.verify_delegate(tuf::ROOT, &new_root).map_err(|err| anyhow!("new root is not authorized by the current root: {err:#}"))?;
    new_root.verify_delegate(tuf::ROOT, &new_root).map_err(|err| anyhow!("new root self-verification failed: {err:#}"))?;
    let root_bytes = new_root.to_bytes()?;
    let private_pem = marshal_plugin_repository_private_key(&new_private_key);
    state.root_version += 1;
    let version = state.key_versions.get(&role).copied().unwrap_or_default() + 1;
    state.key_versions.insert(role.clone(), version);
    state.updated_at = now().format(RFC3339_NANO);
    let journal = PluginRepositoryPublisherRotationJournal {
        format_version: PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION,
        role: role.clone(),
        new_key_version: version,
        new_root_version: state.root_version,
        private_key_pem: GoSlice::from(private_pem),
        root: RawJson::new(root_bytes),
        state: state.clone(),
    };
    write_plugin_package_json_atomic(&filepath_join(&workspace, "rotation.json"), &journal, false)?;
    recover_plugin_repository_publisher_rotation(&workspace)?;
    let mut result = publish_plugin_repository_workspace(&workspace).map_err(|err| anyhow!("key rotation was committed but publishing the new root failed: {err:#}"))?;
    result.insert("rotated_role".to_string(), string(&role));
    result.insert("root_version".to_string(), GoValue::Int(state.root_version));
    write_plugin_package_cli_json(stdout, &GoValue::Object(result))
}

/// Go `publishPluginRepositoryWorkspace`: the next public tree built beside
/// the active one and swapped in through the publish journal.
pub fn publish_plugin_repository_workspace(workspace: &str) -> Result<std::collections::BTreeMap<String, GoValue>> {
    let (workspace, state) = load_plugin_repository_publisher_workspace(workspace)?;
    let metadata_version = state.metadata_version + 1;
    if metadata_version < 1 {
        return Err(anyhow!("repository metadata version overflow"));
    }
    let id = new_plugin_package_id()?;
    let next_name = format!(".public-next-{id}");
    let backup_name = format!(".public-backup-{id}");
    let next_dir = filepath_join(&workspace, &next_name);
    mkdir_private(&next_dir)?;
    let prepared = (|| -> Result<(String, PluginRepositoryPublisherJournal)> {
        let root_hash = build_plugin_repository_public_tree(&workspace, &next_dir, &state, metadata_version)?;
        let mut candidate_state = state.clone();
        candidate_state.metadata_version = metadata_version;
        candidate_state.updated_at = now().format(RFC3339_NANO);
        let journal = PluginRepositoryPublisherJournal {
            format_version: PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION,
            id: id.clone(),
            phase: "prepared".to_string(),
            next_dir: next_name.clone(),
            backup_dir: backup_name.clone(),
            state: candidate_state,
        };
        write_plugin_package_json_atomic(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_JOURNAL_FILE), &journal, false)?;
        Ok((root_hash, journal))
    })();
    let (root_hash, journal) = match prepared {
        Ok(prepared) => prepared,
        Err(err) => {
            let _ = remove_plugin_package_managed_path(&workspace, &next_dir);
            return Err(err);
        }
    };
    complete_plugin_repository_publisher_journal(&workspace, journal)?;
    let public = filepath_join(&workspace, "public");
    Ok(object(vec![
        ("status", string("published")),
        ("public_directory", string(&public)),
        ("initial_root", string(&filepath_join(&filepath_join(&public, "metadata"), "root.json"))),
        ("root_sha256", string(&root_hash)),
        ("root_version", GoValue::Int(state.root_version)),
        ("metadata_version", GoValue::Int(metadata_version)),
        ("target_count", GoValue::Int(state.targets.len() as i64)),
    ]))
}

/// Go `buildPluginRepositoryPublicTree`: signed targets, snapshot and
/// timestamp metadata of `metadata_version` and the target files under
/// `public_root`; every root version copied; the current root's digest.
pub fn build_plugin_repository_public_tree(workspace: &str, public_root: &str, state: &PluginRepositoryPublisherState, metadata_version: i64) -> Result<String> {
    let (root, current_root_bytes) = load_plugin_repository_publisher_root(workspace, state.root_version)?;
    // Go checks the expiry with its own time.Now() just before taking the
    // tree's; one instant serves both here.
    let now = now();
    if root.signed.is_expired(&now) {
        return Err(anyhow!("repository root metadata is expired; rotate a top-level key to renew it"));
    }
    let targets_key = load_plugin_repository_publisher_role_key(workspace, state, tuf::TARGETS)?;
    let snapshot_key = load_plugin_repository_publisher_role_key(workspace, state, tuf::SNAPSHOT)?;
    let timestamp_key = load_plugin_repository_publisher_role_key(workspace, state, tuf::TIMESTAMP)?;
    let mut targets = tuf::new_targets(now.add(days(PLUGIN_REPOSITORY_PUBLISHER_TARGETS_DAYS)));
    targets.signed.version = metadata_version;
    for target in state.targets.iter() {
        let archive_path = filepath_join(workspace, &from_slash(&target.archive_path));
        let (_, data, info) = read_plugin_cli_regular_file(&archive_path, PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES)?;
        if info.len() as i64 != target.length || hex_encode(&Sha256::digest(&data)) != target.archive_sha256 {
            return Err(anyhow!("repository package {} {} failed state integrity validation", target.plugin_id, target.version));
        }
        let target_path = plugin_repository_publisher_target_path(target);
        let mut metadata = TargetFiles::from_bytes(&target_path, &data, &["sha256"])?;
        let custom = veer_gocompat::json::marshal(&plugin_repository_publisher_metadata(target)).map_err(|err| anyhow!("{err}"))?;
        metadata.custom = Some(RawJson::new(custom));
        targets.signed.targets.insert(target_path.clone(), Some(metadata));
        let public_target = plugin_repository_public_target_path(public_root, &target_path, &target.archive_sha256);
        write_plugin_package_file_atomic(&public_target, &data, false, 0o644)?;
    }
    sign_plugin_repository_metadata(&mut targets, &targets_key)?;
    root.verify_delegate(tuf::TARGETS, &targets).map_err(|err| anyhow!("verify targets metadata: {err:#}"))?;
    let targets_bytes = targets.to_bytes()?;
    let mut snapshot = tuf::new_snapshot(now.add(days(PLUGIN_REPOSITORY_PUBLISHER_SNAPSHOT_DAYS)));
    snapshot.signed.version = metadata_version;
    snapshot.signed.meta.insert("targets.json".to_string(), Some(plugin_repository_publisher_meta_file(metadata_version, &targets_bytes)));
    sign_plugin_repository_metadata(&mut snapshot, &snapshot_key)?;
    root.verify_delegate(tuf::SNAPSHOT, &snapshot).map_err(|err| anyhow!("verify snapshot metadata: {err:#}"))?;
    let snapshot_bytes = snapshot.to_bytes()?;
    let mut timestamp = tuf::new_timestamp(now.add(days(PLUGIN_REPOSITORY_PUBLISHER_TIMESTAMP_DAYS)));
    timestamp.signed.version = metadata_version;
    timestamp.signed.meta.insert("snapshot.json".to_string(), Some(plugin_repository_publisher_meta_file(metadata_version, &snapshot_bytes)));
    sign_plugin_repository_metadata(&mut timestamp, &timestamp_key)?;
    root.verify_delegate(tuf::TIMESTAMP, &timestamp).map_err(|err| anyhow!("verify timestamp metadata: {err:#}"))?;
    let timestamp_bytes = timestamp.to_bytes()?;
    let metadata_dir = filepath_join(public_root, "metadata");
    for version in 1..=state.root_version {
        let (_, root_bytes) = load_plugin_repository_publisher_root(workspace, version)?;
        write_plugin_package_file_atomic(&filepath_join(&metadata_dir, &format!("{version}.root.json")), &root_bytes, false, 0o644)?;
    }
    for (name, data) in [
        ("root.json".to_string(), &current_root_bytes),
        (format!("{metadata_version}.targets.json"), &targets_bytes),
        (format!("{metadata_version}.snapshot.json"), &snapshot_bytes),
        ("timestamp.json".to_string(), &timestamp_bytes),
    ] {
        write_plugin_package_file_atomic(&filepath_join(&metadata_dir, &name), data, false, 0o644)?;
    }
    Ok(hex_encode(&Sha256::digest(&current_root_bytes)))
}

/// `<public>/targets/<dir>/<sha256>.<base>` of a target path.
fn plugin_repository_public_target_path(public_root: &str, target_path: &str, sha256: &str) -> String {
    let (dir, base) = match target_path.rfind('/') {
        Some(i) => (&target_path[..=i], &target_path[i + 1..]),
        None => ("", target_path),
    };
    let targets = filepath_join(public_root, "targets");
    filepath_join(&filepath_join(&targets, &from_slash(dir.trim_end_matches('/'))), &format!("{sha256}.{base}"))
}

/// Go `pluginRepositoryPublisherMetaFile`.
pub fn plugin_repository_publisher_meta_file(version: i64, data: &[u8]) -> MetaFiles {
    let mut hashes = GoMap::new();
    hashes.insert("sha256".to_string(), tuf::HexBytes(Sha256::digest(data).to_vec()));
    MetaFiles { version, length: data.len() as i64, hashes, unrecognized: Default::default() }
}

/// Go `loadPluginRepositoryPublisherWorkspace`: the absolute workspace and
/// its validated state, after recovering an interrupted rotation and
/// publish.
pub fn load_plugin_repository_publisher_workspace(directory: &str) -> Result<(String, PluginRepositoryPublisherState)> {
    let workspace = filepath_abs(go_trim_space(directory))?;
    let info = std::fs::symlink_metadata(&workspace).map_err(|err| path_error("lstat", &workspace, err))?;
    if info.file_type().is_symlink() || !info.is_dir() {
        return Err(anyhow!("repository workspace must be a regular directory"));
    }
    recover_plugin_repository_publisher_rotation(&workspace)?;
    recover_plugin_repository_publisher_publish(&workspace)?;
    let mut state = PluginRepositoryPublisherState::default();
    read_plugin_repository_json(&filepath_join(&workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES, &mut state)?;
    validate_plugin_repository_publisher_state(&workspace, &state)?;
    Ok((workspace, state))
}

/// Go `validatePluginRepositoryPublisherState`: versions, times, keys of
/// every role matching the current root, targets valid and present.
pub fn validate_plugin_repository_publisher_state(workspace: &str, state: &PluginRepositoryPublisherState) -> Result<()> {
    if state.format_version != PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION || state.root_version < 1 || state.metadata_version < 0 {
        return Err(anyhow!("repository publisher state version is invalid"));
    }
    let created_at = GoTime::parse(RFC3339_NANO, &state.created_at);
    let updated_at = GoTime::parse(RFC3339_NANO, &state.updated_at);
    match (&created_at, &updated_at) {
        (Ok(created), Ok(updated)) if !created.is_zero() && !updated.before(created) => {}
        _ => return Err(anyhow!("repository publisher timestamps are invalid")),
    }
    if state.key_versions.len() != 4 {
        return Err(anyhow!("repository publisher key state is incomplete"));
    }
    for role in plugin_repository_top_level_roles() {
        if state.key_versions.get(role).copied().unwrap_or_default() < 1 {
            return Err(anyhow!("repository publisher {role} key version is invalid"));
        }
    }
    if state.targets.len() > PLUGIN_REPOSITORY_MAX_TARGETS {
        return Err(anyhow!("repository publisher target count exceeds {PLUGIN_REPOSITORY_MAX_TARGETS}"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for target in state.targets.iter() {
        let catalog_target = PluginRepositoryTarget {
            target: plugin_repository_publisher_target_path(target),
            plugin_id: target.plugin_id.clone(),
            name: target.name.clone(),
            description: target.description.clone(),
            version: target.version.clone(),
            channel: target.channel.clone(),
            stability: target.stability.clone(),
            compatibility: clone_plugin_compatibility(target.compatibility.as_deref()),
            dependencies: GoSlice::appended(target.dependencies.to_vec()),
            conflicts: GoSlice::appended(target.conflicts.to_vec()),
            length: target.length,
            sha256: target.archive_sha256.clone(),
            revoked: target.revoked,
            revocation_reason: target.revocation_reason.clone(),
        };
        validate_plugin_repository_catalog_target(&catalog_target).map_err(|err| anyhow!("repository publisher target {}: {err:#}", target.plugin_id))?;
        let expected_archive = format!("packages/{}/{}/{}/package.tar.gz", target.channel, target.plugin_id, target.version);
        if target.archive_path != expected_archive {
            return Err(anyhow!("repository publisher target {} archive path is invalid", target.plugin_id));
        }
        if !seen.insert(format!("{}\0{}\0{}", target.plugin_id, target.version, target.channel)) {
            return Err(anyhow!("repository publisher contains duplicate target {} {}", target.plugin_id, target.version));
        }
        let archive_path = filepath_join(workspace, &from_slash(&target.archive_path));
        let info = std::fs::symlink_metadata(&archive_path).map_err(|err| anyhow!("repository publisher package {}: {:#}", target.plugin_id, path_error("lstat", &archive_path, err)))?;
        if info.file_type().is_symlink() || !info.is_file() || info.len() as i64 != target.length {
            return Err(anyhow!("repository publisher package {} is not a bounded regular file", target.plugin_id));
        }
    }
    let (root, _) = load_plugin_repository_publisher_root(workspace, state.root_version)?;
    if root.signed.version != state.root_version {
        return Err(anyhow!("repository root version does not match publisher state"));
    }
    root.verify_delegate(tuf::ROOT, &root).map_err(|err| anyhow!("repository root self-verification failed: {err:#}"))?;
    for role in plugin_repository_top_level_roles() {
        let private_key = load_plugin_repository_publisher_role_key(workspace, state, role)?;
        let key_id = Key::from_ed25519_public_key(&private_key[32..]).id();
        if !key_id.is_ok_and(|key_id| plugin_repository_role_contains_key(&root.signed, role, &key_id)) {
            return Err(anyhow!("repository {role} private key does not match current root metadata"));
        }
    }
    Ok(())
}

/// Go `recoverPluginRepositoryPublisherPublish`.
pub fn recover_plugin_repository_publisher_publish(workspace: &str) -> Result<()> {
    let journal_path = filepath_join(workspace, PLUGIN_REPOSITORY_PUBLISHER_JOURNAL_FILE);
    let mut journal = PluginRepositoryPublisherJournal::default();
    if let Err(err) = read_plugin_repository_json(&journal_path, PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES, &mut journal) {
        if plugin_package_error_is_not_exist(&err) {
            return Ok(());
        }
        return Err(anyhow!("read repository publish journal: {err:#}"));
    }
    validate_plugin_repository_publisher_journal(&journal)?;
    complete_plugin_repository_publisher_journal(workspace, journal)
}

/// Go `validatePluginRepositoryPublisherJournal`.
pub fn validate_plugin_repository_publisher_journal(journal: &PluginRepositoryPublisherJournal) -> Result<()> {
    if journal.format_version != PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION
        || validate_plugin_package_id(&journal.id).is_err()
        || journal.next_dir != format!(".public-next-{}", journal.id)
        || journal.backup_dir != format!(".public-backup-{}", journal.id)
    {
        return Err(anyhow!("repository publish journal identity is invalid"));
    }
    if !matches!(journal.phase.as_str(), "prepared" | "old_moved" | "new_moved") {
        return Err(anyhow!("repository publish journal phase is invalid"));
    }
    if journal.state.metadata_version < 1 {
        return Err(anyhow!("repository publish journal state is invalid"));
    }
    Ok(())
}

/// Go `completePluginRepositoryPublisherJournal`: the swap of the public
/// trees driven forward from whatever state a crash left, then the state
/// committed and the journal removed.
pub fn complete_plugin_repository_publisher_journal(workspace: &str, mut journal: PluginRepositoryPublisherJournal) -> Result<()> {
    validate_plugin_repository_publisher_journal(&journal)?;
    let (current_state, state_committed) = validate_plugin_repository_publisher_journal_transition(workspace, &journal.state)?;
    let public_dir = filepath_join(workspace, "public");
    let next_dir = filepath_join(workspace, &journal.next_dir);
    let backup_dir = filepath_join(workspace, &journal.backup_dir);
    let mut public_exists = plugin_repository_publisher_directory_exists(&public_dir)?;
    let mut next_exists = plugin_repository_publisher_directory_exists(&next_dir)?;
    let mut backup_exists = plugin_repository_publisher_directory_exists(&backup_dir)?;
    let journal_path = filepath_join(workspace, PLUGIN_REPOSITORY_PUBLISHER_JOURNAL_FILE);
    if public_exists && next_exists && (journal.phase != "prepared" || backup_exists) {
        return Err(anyhow!("repository publish recovery found both active and candidate public trees"));
    }
    if !backup_exists && public_exists && !next_exists {
        if !state_committed && current_state.metadata_version != 0 {
            return Err(anyhow!("repository publish candidate and backup disappeared before state commit"));
        }
        journal.phase = "new_moved".to_string();
    }
    if public_exists && backup_exists && !next_exists {
        journal.phase = "new_moved".to_string();
    }
    if !public_exists && next_exists {
        if !backup_exists && !matches!(plugin_repository_publisher_directory_exists(&public_dir), Ok(false)) {
            return Err(anyhow!("repository publish recovery state is inconsistent"));
        }
        journal.phase = "old_moved".to_string();
    }
    if journal.phase == "prepared" {
        if public_exists {
            crate::plugin_package_trust::rename(&public_dir, &backup_dir).map_err(|err| anyhow!("move previous public repository: {err:#}"))?;
            backup_exists = true;
        }
        journal.phase = "old_moved".to_string();
        write_plugin_package_json_atomic(&journal_path, &journal, true)?;
    }
    if journal.phase == "old_moved" {
        public_exists = plugin_repository_publisher_directory_exists(&public_dir).unwrap_or(false);
        next_exists = plugin_repository_publisher_directory_exists(&next_dir).unwrap_or(false);
        if !public_exists {
            if !next_exists {
                return Err(anyhow!("repository publish candidate disappeared during recovery"));
            }
            crate::plugin_package_trust::rename(&next_dir, &public_dir).map_err(|err| anyhow!("activate public repository: {err:#}"))?;
        }
        journal.phase = "new_moved".to_string();
        write_plugin_package_json_atomic(&journal_path, &journal, true)?;
    }
    if !plugin_repository_publisher_directory_exists(&public_dir)? {
        return Err(anyhow!("active public repository is missing"));
    }
    validate_plugin_repository_publisher_public_tree(&public_dir, &journal.state).map_err(|err| anyhow!("validate active public repository: {err:#}"))?;
    write_plugin_package_json_atomic(&filepath_join(workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), &journal.state, true)
        .map_err(|err| anyhow!("commit repository publisher state: {err:#}"))?;
    if backup_exists {
        remove_plugin_package_managed_path(workspace, &backup_dir)?;
    }
    if plugin_repository_publisher_directory_exists(&next_dir).unwrap_or(false) {
        remove_plugin_package_managed_path(workspace, &next_dir)?;
    }
    std::fs::remove_file(&journal_path).map_err(|err| path_error("remove", &journal_path, err))
}

/// Go `validatePluginRepositoryPublisherJournalTransition`: the candidate
/// is the current state or exactly its next metadata version.
fn validate_plugin_repository_publisher_journal_transition(workspace: &str, candidate: &PluginRepositoryPublisherState) -> Result<(PluginRepositoryPublisherState, bool)> {
    let mut current = PluginRepositoryPublisherState::default();
    read_plugin_repository_json(&filepath_join(workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES, &mut current)
        .map_err(|err| anyhow!("read repository state before publish recovery: {err:#}"))?;
    validate_plugin_repository_publisher_state(workspace, candidate).map_err(|err| anyhow!("validate repository publish candidate state: {err:#}"))?;
    if deep_equal_publisher_state(&current, candidate) {
        return Ok((current, true));
    }
    if candidate.metadata_version != current.metadata_version + 1 {
        return Err(anyhow!("repository publish journal metadata version is not consecutive"));
    }
    let mut expected = current.clone();
    expected.metadata_version = candidate.metadata_version;
    expected.updated_at = candidate.updated_at.clone();
    if !deep_equal_publisher_state(&expected, candidate) {
        return Err(anyhow!("repository publish journal changes state outside the metadata version"));
    }
    Ok((current, false))
}

/// Go `validatePluginRepositoryPublisherPublicTree`: the public tree is a
/// complete, verified repository of `state`.
pub fn validate_plugin_repository_publisher_public_tree(public_dir: &str, state: &PluginRepositoryPublisherState) -> Result<()> {
    if state.metadata_version < 1 {
        return Err(anyhow!("published metadata version is invalid"));
    }
    let metadata_dir = filepath_join(public_dir, "metadata");
    let read = |name: &str| -> Result<Vec<u8>> { Ok(read_plugin_cli_regular_file(&filepath_join(&metadata_dir, name), PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES)?.1) };
    let root_bytes = read("root.json")?;
    let versioned_root_bytes = read(&format!("{}.root.json", state.root_version))?;
    if root_bytes != versioned_root_bytes {
        return Err(anyhow!("current and versioned root metadata differ"));
    }
    let root = match Metadata::<RootType>::from_bytes(&root_bytes) {
        Ok(root) if root.signed.version == state.root_version => root,
        _ => return Err(anyhow!("published root metadata is invalid")),
    };
    root.verify_delegate(tuf::ROOT, &root).map_err(|err| anyhow!("verify published root metadata: {err:#}"))?;

    let targets_bytes = read(&format!("{}.targets.json", state.metadata_version))?;
    let targets = match Metadata::<tuf::TargetsType>::from_bytes(&targets_bytes) {
        Ok(targets) if targets.signed.version == state.metadata_version && targets.signed.targets.len() == state.targets.len() => targets,
        _ => return Err(anyhow!("published targets metadata is invalid")),
    };
    root.verify_delegate(tuf::TARGETS, &targets).map_err(|err| anyhow!("verify published targets metadata: {err:#}"))?;
    for target in state.targets.iter() {
        let target_path = plugin_repository_publisher_target_path(target);
        let metadata = targets.signed.targets.get(&target_path).and_then(Option::as_ref);
        let valid = metadata.is_some_and(|metadata| {
            metadata.length == target.length && metadata.hashes.get("sha256").map(tuf::hex_string).unwrap_or_default() == target.archive_sha256
        });
        if !valid {
            return Err(anyhow!("published target metadata for {} {} is invalid", target.plugin_id, target.version));
        }
        let public_target = plugin_repository_public_target_path(public_dir, &target_path, &target.archive_sha256);
        let (_, data, info) = read_plugin_cli_regular_file(&public_target, PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES)?;
        if info.len() as i64 != target.length || hex_encode(&Sha256::digest(&data)) != target.archive_sha256 {
            return Err(anyhow!("published target file for {} {} failed integrity validation", target.plugin_id, target.version));
        }
    }

    let snapshot_bytes = read(&format!("{}.snapshot.json", state.metadata_version))?;
    let snapshot = match Metadata::<tuf::SnapshotType>::from_bytes(&snapshot_bytes) {
        Ok(snapshot) if snapshot.signed.version == state.metadata_version => snapshot,
        _ => return Err(anyhow!("published snapshot metadata is invalid")),
    };
    root.verify_delegate(tuf::SNAPSHOT, &snapshot).map_err(|err| anyhow!("verify published snapshot metadata: {err:#}"))?;
    let targets_meta = snapshot.signed.meta.get("targets.json").and_then(Option::as_ref);
    if !targets_meta.is_some_and(|meta| meta.version == state.metadata_version && meta.verify_length_hashes(&targets_bytes).is_ok()) {
        return Err(anyhow!("published snapshot targets reference is invalid"));
    }

    let timestamp_bytes = read("timestamp.json")?;
    let timestamp = match Metadata::<tuf::TimestampType>::from_bytes(&timestamp_bytes) {
        Ok(timestamp) if timestamp.signed.version == state.metadata_version => timestamp,
        _ => return Err(anyhow!("published timestamp metadata is invalid")),
    };
    root.verify_delegate(tuf::TIMESTAMP, &timestamp).map_err(|err| anyhow!("verify published timestamp metadata: {err:#}"))?;
    let snapshot_meta = timestamp.signed.meta.get("snapshot.json").and_then(Option::as_ref);
    if !snapshot_meta.is_some_and(|meta| meta.version == state.metadata_version && meta.verify_length_hashes(&snapshot_bytes).is_ok()) {
        return Err(anyhow!("published timestamp snapshot reference is invalid"));
    }
    Ok(())
}

/// Go `recoverPluginRepositoryPublisherRotation`: the new key, the new
/// root and the state of a committed rotation journal written (each only
/// when missing, refusing different data), then the journal removed.
pub fn recover_plugin_repository_publisher_rotation(workspace: &str) -> Result<()> {
    let journal_path = filepath_join(workspace, "rotation.json");
    let mut journal = PluginRepositoryPublisherRotationJournal::default();
    if let Err(err) = read_plugin_repository_json(&journal_path, PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES, &mut journal) {
        if plugin_package_error_is_not_exist(&err) {
            return Ok(());
        }
        return Err(anyhow!("read repository key rotation journal: {err:#}"));
    }
    if journal.format_version != PLUGIN_REPOSITORY_PUBLISHER_FORMAT_VERSION
        || !plugin_repository_top_level_role(&journal.role)
        || journal.new_key_version < 2
        || journal.new_root_version < 2
        || journal.state.root_version != journal.new_root_version
        || journal.state.key_versions.get(&journal.role).copied().unwrap_or_default() != journal.new_key_version
        || journal.private_key_pem.is_empty()
        || journal.root.as_bytes().is_empty()
    {
        return Err(anyhow!("repository key rotation journal is invalid"));
    }
    let root = match Metadata::<RootType>::from_bytes(journal.root.as_bytes()) {
        Ok(root) if root.signed.version == journal.new_root_version && root.verify_delegate(tuf::ROOT, &root).is_ok() => root,
        _ => return Err(anyhow!("repository key rotation root is invalid")),
    };
    let private_key = parse_plugin_repository_private_key_pem(&journal.private_key_pem).map_err(|err| anyhow!("repository key rotation private key is invalid: {err:#}"))?;
    let key_id = Key::from_ed25519_public_key(&private_key[32..]).id();
    if !key_id.is_ok_and(|key_id| plugin_repository_role_contains_key(&root.signed, &journal.role, &key_id)) {
        return Err(anyhow!("repository key rotation private key does not match the new root role"));
    }
    let mut current = PluginRepositoryPublisherState::default();
    read_plugin_repository_json(&filepath_join(workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES, &mut current)
        .map_err(|err| anyhow!("read pre-rotation repository state: {err:#}"))?;
    if current.root_version == journal.new_root_version {
        if !deep_equal_publisher_state(&current, &journal.state) {
            return Err(anyhow!("repository key rotation state changed after commit"));
        }
    } else {
        if journal.new_root_version != current.root_version + 1 || journal.new_key_version != current.key_versions.get(&journal.role).copied().unwrap_or_default() + 1 {
            return Err(anyhow!("repository key rotation versions are not consecutive"));
        }
        let (old_root, _) = load_plugin_repository_publisher_root(workspace, current.root_version)?;
        old_root.verify_delegate(tuf::ROOT, &root).map_err(|err| anyhow!("repository key rotation is not authorized by the previous root: {err:#}"))?;
    }
    write_plugin_repository_publisher_file_idempotent(&plugin_repository_publisher_key_path(workspace, &journal.role, journal.new_key_version), &journal.private_key_pem, 0o600)?;
    write_plugin_repository_publisher_file_idempotent(&plugin_repository_publisher_root_path(workspace, journal.new_root_version), journal.root.as_bytes(), 0o600)?;
    write_plugin_package_json_atomic(&filepath_join(workspace, PLUGIN_REPOSITORY_PUBLISHER_STATE_FILE), &journal.state, true)?;
    std::fs::remove_file(&journal_path).map_err(|err| path_error("remove", &journal_path, err))
}

/// Go `writePluginRepositoryPublisherFileIdempotent`.
pub fn write_plugin_repository_publisher_file_idempotent(path: &str, data: &[u8], mode: u32) -> Result<()> {
    match read_plugin_cli_regular_file(path, PLUGIN_REPOSITORY_PUBLISHER_MAX_STATE_BYTES) {
        Ok((_, current, _)) => {
            if current != data {
                return Err(anyhow!("repository recovery path {} contains different data", path_base(path)));
            }
            Ok(())
        }
        Err(err) if plugin_package_error_is_not_exist(&err) => write_plugin_package_file_atomic(path, data, false, mode),
        Err(err) => Err(err),
    }
}

/// Go `pluginRepositoryPublisherDirectoryExists`.
pub fn plugin_repository_publisher_directory_exists(path: &str) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(path_error("lstat", path, err)),
        Ok(info) if info.file_type().is_symlink() || !info.is_dir() => Err(anyhow!("repository publisher path {path} is not a regular directory")),
        Ok(_) => Ok(true),
    }
}

/// Go `pluginRepositoryTopLevelRoles`.
pub fn plugin_repository_top_level_roles() -> [&'static str; 4] {
    [tuf::ROOT, tuf::TARGETS, tuf::SNAPSHOT, tuf::TIMESTAMP]
}

/// Go `pluginRepositoryTopLevelRole`.
pub fn plugin_repository_top_level_role(role: &str) -> bool {
    plugin_repository_top_level_roles().contains(&role)
}

/// Go `pluginRepositoryRoleContainsKey` of `root.Roles[role]`.
fn plugin_repository_role_contains_key(root: &RootType, role: &str, key_id: &str) -> bool {
    if key_id.is_empty() {
        return false;
    }
    root.roles.get(role).and_then(Option::as_ref).is_some_and(|entry| entry.key_ids.iter().any(|id| id == key_id))
}

/// Go `pluginRepositoryPublisherKeyPath`.
pub fn plugin_repository_publisher_key_path(workspace: &str, role: &str, version: i64) -> String {
    filepath_join(&filepath_join(workspace, "keys"), &format!("{role}-{version}.pem"))
}

/// Go `pluginRepositoryPublisherRootPath`.
pub fn plugin_repository_publisher_root_path(workspace: &str, version: i64) -> String {
    filepath_join(&filepath_join(workspace, "roots"), &format!("{version}.root.json"))
}

/// Go `loadPluginRepositoryPublisherRoleKey`.
pub fn load_plugin_repository_publisher_role_key(workspace: &str, state: &PluginRepositoryPublisherState, role: &str) -> Result<[u8; 64]> {
    let version = state.key_versions.get(role).copied().unwrap_or_default();
    if !plugin_repository_top_level_role(role) || version < 1 {
        return Err(anyhow!("repository role key state is invalid"));
    }
    load_plugin_package_private_key(&plugin_repository_publisher_key_path(workspace, role, version)).map_err(|err| anyhow!("load repository {role} key: {err:#}"))
}

/// Go `loadPluginRepositoryPublisherRoot`: a root version, parsed, and its
/// bytes.
pub fn load_plugin_repository_publisher_root(workspace: &str, version: i64) -> Result<(Metadata<RootType>, Vec<u8>)> {
    if version < 1 {
        return Err(anyhow!("repository root version is invalid"));
    }
    let (_, data, _) = read_plugin_cli_regular_file(&plugin_repository_publisher_root_path(workspace, version), PLUGIN_REPOSITORY_MAX_ROOT_BYTES)?;
    let root = Metadata::<RootType>::from_bytes(&data).map_err(|err| anyhow!("parse repository root {version}: {err:#}"))?;
    Ok((root, data))
}

/// Go `marshalPluginRepositoryPrivateKey`: PKCS#8 PEM.
pub fn marshal_plugin_repository_private_key(private_key: &[u8; 64]) -> Vec<u8> {
    let seed: [u8; 32] = private_key[..32].try_into().expect("64-byte key");
    keys::pem_encode("PRIVATE KEY", &keys::marshal_pkcs8_ed25519(&seed))
}

/// Go `parsePluginRepositoryPrivateKeyPEM`: exactly one PKCS#8 Ed25519 PEM.
pub fn parse_plugin_repository_private_key_pem(data: &[u8]) -> Result<[u8; 64]> {
    let (block, rest) = keys::pem_decode(data);
    let Some(block) = block.filter(|_| go_trim_space(&String::from_utf8_lossy(rest)).is_empty()) else {
        return Err(anyhow!("private key PEM is invalid"));
    };
    match keys::parse_pkcs8_ed25519(&block.bytes)? {
        Some(seed) => crate::plugin_package_cli::private_key_from_seed(&seed),
        None => Err(anyhow!("private key is not Ed25519")),
    }
}

/// Go `writePluginRepositoryPrivateKey`.
fn write_plugin_repository_private_key(path: &str, private_key: &[u8; 64]) -> Result<()> {
    write_plugin_package_file_atomic(path, &marshal_plugin_repository_private_key(private_key), false, 0o600)
}

/// Go `signPluginRepositoryMetadata`.
pub fn sign_plugin_repository_metadata<T: SignedType>(metadata: &mut Metadata<T>, private_key: &[u8; 64]) -> Result<()> {
    let pair = tuf::ed25519_key_pair_from_private(private_key)?;
    metadata.sign(&pair)?;
    Ok(())
}

/// Go `inspectPluginRepositoryPublisherArchive`: the package's identity,
/// its loaded plugin and its bytes.
pub fn inspect_plugin_repository_publisher_archive(path: &str) -> Result<(PluginPackageCLIArchiveInfo, LoadedPlugin, Vec<u8>)> {
    let (abs_archive, data, info) = read_plugin_cli_regular_file(path, PLUGIN_PACKAGE_MAX_ARCHIVE_BYTES)?;
    let digest = hex_encode(&Sha256::digest(&data));
    let temp_root = TempDir::new("veer-plugin-repository-*")?;
    let plugin_root = extract_plugin_package_archive(&abs_archive, &temp_root.path)?;
    let plugin = validate_plugin_package_source(&plugin_root)?;
    if path_base(&plugin_root) != plugin.id() {
        return Err(anyhow!(
            "plugin package directory {} does not match manifest id {}",
            veer_gocompat::fmt::quote(&path_base(&plugin_root)),
            veer_gocompat::fmt::quote(plugin.id())
        ));
    }
    let archive = PluginPackageCLIArchiveInfo { plugin_id: plugin.id().to_string(), version: plugin.version().to_string(), archive: abs_archive, archive_sha256: digest, bytes: info.len() as i64 };
    Ok((archive, plugin, data))
}

/// Go `sortPluginRepositoryPublisherTargets`: by plugin, version, channel.
pub fn sort_plugin_repository_publisher_targets(targets: &mut [PluginRepositoryPublisherTarget]) {
    let zero = || Version::strict_new("0.0.0").expect("valid version");
    targets.sort_by(|a, b| {
        a.plugin_id
            .cmp(&b.plugin_id)
            .then_with(|| Version::strict_new(&a.version).unwrap_or_else(|_| zero()).compare(&Version::strict_new(&b.version).unwrap_or_else(|_| zero())))
            .then_with(|| a.channel.cmp(&b.channel))
    });
}

/// Go `pluginRepositoryPublisherTargetPath`.
pub fn plugin_repository_publisher_target_path(target: &PluginRepositoryPublisherTarget) -> String {
    format!("plugins/{}/{}/{}/package.tar.gz", target.channel, target.plugin_id, target.version)
}

/// Go `pluginRepositoryPublisherTarget.pluginRepositoryMetadata`.
pub fn plugin_repository_publisher_metadata(target: &PluginRepositoryPublisherTarget) -> PluginRepositoryTargetMetadata {
    PluginRepositoryTargetMetadata {
        format_version: PLUGIN_REPOSITORY_TARGET_FORMAT_VERSION,
        kind: PLUGIN_REPOSITORY_TARGET_KIND.to_string(),
        plugin_id: target.plugin_id.clone(),
        name: target.name.clone(),
        description: target.description.clone(),
        version: target.version.clone(),
        channel: target.channel.clone(),
        stability: target.stability.clone(),
        compatibility: clone_plugin_compatibility(target.compatibility.as_deref()),
        dependencies: GoSlice::appended(target.dependencies.to_vec()),
        conflicts: GoSlice::appended(target.conflicts.to_vec()),
        revoked: target.revoked,
        revocation_reason: target.revocation_reason.clone(),
    }
}

/// Go `reflect.DeepEqual` of two publisher targets.
fn deep_equal_publisher_target(a: &PluginRepositoryPublisherTarget, b: &PluginRepositoryPublisherTarget) -> bool {
    a.plugin_id == b.plugin_id
        && a.name == b.name
        && a.description == b.description
        && a.version == b.version
        && a.channel == b.channel
        && a.stability == b.stability
        && deep_equal_compatibility(a.compatibility.as_deref(), b.compatibility.as_deref())
        && deep_equal_dependencies(&a.dependencies, &b.dependencies)
        && deep_equal_conflicts(&a.conflicts, &b.conflicts)
        && a.archive_path == b.archive_path
        && a.archive_sha256 == b.archive_sha256
        && a.length == b.length
        && a.revoked == b.revoked
        && a.revocation_reason == b.revocation_reason
}

/// Go `reflect.DeepEqual` of two publisher states (nil and empty maps and
/// slices differ).
pub fn deep_equal_publisher_state(a: &PluginRepositoryPublisherState, b: &PluginRepositoryPublisherState) -> bool {
    a.format_version == b.format_version
        && a.root_version == b.root_version
        && a.metadata_version == b.metadata_version
        && a.key_versions.is_nil() == b.key_versions.is_nil()
        && *a.key_versions == *b.key_versions
        && a.created_at == b.created_at
        && a.updated_at == b.updated_at
        && a.targets.is_nil() == b.targets.is_nil()
        && a.targets.len() == b.targets.len()
        && a.targets.iter().zip(b.targets.iter()).all(|(x, y)| deep_equal_publisher_target(x, y))
}

#[cfg(test)]
mod tests;
