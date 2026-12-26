//! `veer token hash` and `veer token reset`: keeping the config's API key
//! as SHA-256 only (crate::management_token). `create`, `list` and `revoke`
//! are about the read-only keys of the running daemon
//! (crate::api_cli::run_token_key_cli).
//!
//! The first two edit config.json in place: only the key's members change,
//! every other byte (order, formatting, keys this binary does not know)
//! stays, and the result must load (load_config_data) before it replaces
//! the file. They also write the key under its present name (`api_key`,
//! `api_key_sha256`) where the config has the former one (`web_token`),
//! and drop the plugin administrator token configs from before the API key
//! may still have. Neither talks to a running daemon: the service applies
//! the change when it restarts.

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::fmt::quote;
use veer_gocompat::strings::equal_fold;

use crate::api_cli::{run_token_key_cli, TOKEN_KEY_COMMANDS};
use crate::cli_main::cli_flag_error;
use crate::config::{
    load_config_data, API_KEY, API_KEY_SHA256, LEGACY_WEB_TOKEN, LEGACY_WEB_TOKEN_SHA256, RETIRED_PLUGIN_ADMIN_TOKEN, RETIRED_PLUGIN_ADMIN_TOKEN_SHA256,
};
use crate::config_document::{apply_edits, ConfigDocument, Edit};
use crate::kernel_module_cli::kernel_helper_cli_install_dir;
use crate::management_token::{generate_management_token, management_token_sha256_hex};
use crate::plugin_package_trust::hex_encode;
use crate::plugin_repository::write_plugin_package_file_atomic;

/// The members that hold the API key, under either name.
const KEY_MEMBERS: [&str; 4] = [API_KEY, API_KEY_SHA256, LEGACY_WEB_TOKEN, LEGACY_WEB_TOKEN_SHA256];
const RETIRED_MEMBERS: [&str; 2] = [RETIRED_PLUGIN_ADMIN_TOKEN, RETIRED_PLUGIN_ADMIN_TOKEN_SHA256];

/// (handled, error). Not handled unless the first argument is `token`.
pub fn run_token_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    if args.first().map(String::as_str) != Some("token") {
        return (false, Ok(()));
    }
    if args.len() < 2 {
        write_token_cli_usage(stderr);
        return (true, Err(anyhow!("token subcommand is required")));
    }
    match args[1].as_str() {
        "hash" => (true, run_token_hash_cli(&args[2..], stdout, stderr)),
        "reset" => (true, run_token_reset_cli(&args[2..], stdout, stderr)),
        sub if TOKEN_KEY_COMMANDS.contains(&sub) => (true, run_token_key_cli(sub, &args[2..], stdout, stderr)),
        "help" | "-h" | "--help" => {
            write_token_cli_usage(stdout);
            (true, Ok(()))
        }
        other => {
            write_token_cli_usage(stderr);
            (true, Err(anyhow!("unknown token subcommand {}", quote(other))))
        }
    }
}

pub fn write_token_cli_usage(w: &mut dyn Write) {
    let _ = w.write_all(
        b"Usage:
  veer token hash [--install-dir DIR] [--config FILE]
  veer token reset [--install-dir DIR] [--config FILE]
  veer token create NAME                   make a read-only API key
  veer token list                          the read-only API keys
  veer token revoke NAME|ID                end one of them

The API Key signs in to the panel and authorizes every API request,
plugin administration included. The config keeps it in plaintext as
api_key, or only its SHA-256 as api_key_sha256; new installs keep only the
SHA-256. Configs from earlier versions may name it web_token: both commands
write it under its present name, and drop the plugin administrator token
those configs may have, which nothing uses any more.
hash replaces the plaintext key with its SHA-256. The key stays valid, but
this host no longer has it: keep a copy wherever clients use it first.
reset makes a new random key, keeps only its SHA-256 and prints the key
once. Clients that use the old key need the new one.
Restart the service to apply either. Web sessions signed in with the key
sign in again.

A read-only key is for monitoring and scripts: as a Bearer token it reads
the status, the statistics and the lists of rules, networks and devices,
and nothing else. It does not sign in to the panel, and it stays valid when
the API key changes. create prints the key once; revoke ends that key alone,
at once. create, list and revoke talk to the running daemon as root through
api.sock in the install directory (--install-dir DIR or --socket PATH) and
take --json.
",
    );
}

/// Parses `install-dir` and `config`; None when the flags asked for help.
fn token_cli_config_path(flags: &mut FlagSet, args: &[String], stderr: &mut dyn Write) -> Result<Option<String>> {
    flags.string("install-dir", "", "Veer install directory (default: directory of this binary)");
    flags.string("config", "", "config of the daemon (default: <install-dir>/config.json)");
    if let Err(err) = flags.parse(args, stderr) {
        cli_flag_error(err.into())?;
        return Ok(None);
    }
    if flags.narg() != 0 {
        return Err(anyhow!("unexpected argument {}", quote(&flags.arg(0))));
    }
    let mut path = flags.get_string("config");
    if path.is_empty() {
        let (_, dir) = kernel_helper_cli_install_dir(&flags.get_string("install-dir"))?;
        path = veer_gocompat::filepath::join(&[&dir, "config.json"]);
    }
    Ok(Some(path))
}

fn is_one_of(key: &str, names: &[&str]) -> bool {
    names.iter().any(|name| equal_fold(key, name))
}

/// The document with the API key as `"api_key_sha256": "<hex>"` in the
/// place of the first member that held it (else at the end), without its
/// other members and without the retired ones.
fn with_api_key_sha256(doc: ConfigDocument, hex: &str) -> Result<ConfigDocument> {
    let path = doc.path.clone();
    let text = format!("\"{API_KEY_SHA256}\": \"{hex}\"");
    let anchor = doc.members.iter().position(|member| is_one_of(&member.key, &KEY_MEMBERS));
    // Takes the others out first: the place of the anchor moves with them.
    let mut doc = doc;
    let anchor_key = anchor.map(|index| doc.members[index].key.clone());
    for name in KEY_MEMBERS.iter().chain(RETIRED_MEMBERS.iter()) {
        if anchor_key.as_deref().is_some_and(|key| equal_fold(key, name)) {
            continue;
        }
        doc = doc.without(name)?;
    }
    let edit = match &anchor_key {
        Some(key) => Edit::replace(doc.member(key)?.expect("the anchor stays"), text),
        None => doc.insert_after(doc.members.last(), text),
    };
    ConfigDocument::parse(&path, apply_edits(&doc.data, vec![edit]))
}

pub fn run_token_hash_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("token hash");
    let Some(path) = token_cli_config_path(&mut flags, args, stderr)? else { return Ok(()) };
    let doc = ConfigDocument::read(&path)?;
    let before = load_config_data(&doc.data).map_err(|err| anyhow!("{path}: {err:#}"))?;
    let digest = before.api_key_digest().ok_or_else(|| anyhow!("{path} has no API key"))?;
    let mut changes = Vec::new();
    for member in &doc.members {
        if is_one_of(&member.key, &[API_KEY, LEGACY_WEB_TOKEN]) && !doc.string_value(member)?.trim().is_empty() {
            changes.push(format!("{} -> {API_KEY_SHA256}", member.key));
        } else if equal_fold(&member.key, LEGACY_WEB_TOKEN_SHA256) {
            changes.push(format!("{} -> {API_KEY_SHA256}", member.key));
        } else if is_one_of(&member.key, &RETIRED_MEMBERS) {
            changes.push(format!("{} removed (the API key does what it did)", member.key));
        }
    }
    if changes.is_empty() {
        let _ = writeln!(stderr, "{path} keeps no plaintext key; nothing to do");
        return Ok(());
    }
    let doc = with_api_key_sha256(doc, &hex_encode(&digest))?;
    let after = load_config_data(&doc.data).map_err(|err| anyhow!("the converted config does not load: {err:#}"))?;
    if after.api_key_digest() != Some(digest) {
        return Err(anyhow!("the converted config would change the key; {path} left as it was"));
    }
    write_plugin_package_file_atomic(&path, &doc.data, true, 0o600)?;
    for line in changes {
        let _ = writeln!(stdout, "{line}");
    }
    let _ = writeln!(
        stderr,
        "{path} now keeps only the SHA-256 of the API key. It stays valid, but this host no longer has it. Restart the service to apply."
    );
    Ok(())
}

pub fn run_token_reset_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("token reset");
    // The flag scripts written for two tokens pass; there is one key now.
    flags.bool("web", false, "the same as no flag (the API key was called web_token)");
    flags.bool("plugin-admin", false, "no longer exists: the API key does what the plugin administrator token did");
    let Some(path) = token_cli_config_path(&mut flags, args, stderr)? else { return Ok(()) };
    if flags.get_bool("plugin-admin") {
        return Err(anyhow!("there is no plugin administrator token any more: the API key does what it did; run veer token reset to make a new API key"));
    }
    let doc = ConfigDocument::read(&path)?;
    let key = generate_management_token()?;
    let doc = with_api_key_sha256(doc, &management_token_sha256_hex(&key))?;
    load_config_data(&doc.data).map_err(|err| anyhow!("{path} with the new key does not load: {err:#}"))?;
    write_plugin_package_file_atomic(&path, &doc.data, true, 0o600)?;
    let _ = writeln!(stdout, "{API_KEY}: {key}");
    let _ = writeln!(
        stderr,
        "{path} keeps only the SHA-256: the key is not shown again. Restart the service to apply; clients that use the old key need the new one."
    );
    Ok(())
}

#[cfg(test)]
mod tests;
