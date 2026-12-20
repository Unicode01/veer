//! `veer token hash` and `veer token reset`: keeping the management tokens
//! of the config (web_token, plugin_admin_token) as SHA-256 only
//! (crate::management_token).
//!
//! Both commands edit config.json in place: only the token members change,
//! every other byte (order, formatting, keys this binary does not know)
//! stays, and the result must load (load_config_data) before it replaces
//! the file. Neither talks to a running daemon: the service applies the
//! change when it restarts.

use std::io::Write;

use anyhow::{anyhow, Result};
use veer_gocompat::flag::FlagSet;
use veer_gocompat::fmt::quote;

use crate::cli_main::cli_flag_error;
use crate::config::{go_trim_space, load_config_data};
use crate::config_document::{apply_edits, ConfigDocument, Edit};
use crate::kernel_module_cli::kernel_helper_cli_install_dir;
use crate::management_token::{generate_management_token, management_token_sha256_hex};
use crate::plugin_repository::write_plugin_package_file_atomic;

/// A token of the config: its plaintext and hash members.
struct TokenField {
    plaintext: &'static str,
    hashed: &'static str,
}

const WEB_TOKEN_FIELD: TokenField = TokenField { plaintext: "web_token", hashed: "web_token_sha256" };
const PLUGIN_ADMIN_TOKEN_FIELD: TokenField = TokenField { plaintext: "plugin_admin_token", hashed: "plugin_admin_token_sha256" };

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
  veer token reset [--web] [--plugin-admin] [--install-dir DIR] [--config FILE]

The config keeps web_token and plugin_admin_token in plaintext, or only
their SHA-256 as web_token_sha256 and plugin_admin_token_sha256. New
installs keep only the SHA-256.
hash replaces the plaintext tokens in the config with their SHA-256. The
tokens stay valid, but this host no longer has them: keep a copy wherever
clients use them first.
reset makes a new random token, keeps only its SHA-256 and prints the
token once. Clients that use the old token need the new one.
Restart the service to apply either. Web sessions signed in with the token
sign in again.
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

pub fn run_token_hash_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("token hash");
    let Some(path) = token_cli_config_path(&mut flags, args, stderr)? else { return Ok(()) };
    let doc = ConfigDocument::read(&path)?;
    let before = load_config_data(&doc.data).map_err(|err| anyhow!("{path}: {err:#}"))?;
    let mut edits = Vec::new();
    let mut converted = Vec::new();
    for field in [&WEB_TOKEN_FIELD, &PLUGIN_ADMIN_TOKEN_FIELD] {
        let Some(member) = doc.member(field.plaintext)? else { continue };
        let token = doc.string_value(member)?;
        let token = go_trim_space(&token);
        if token.is_empty() {
            continue;
        }
        edits.push(Edit::replace(member, hashed_member_text(field, &management_token_sha256_hex(token))));
        converted.push(field);
    }
    if converted.is_empty() {
        let _ = writeln!(stderr, "{path} keeps no plaintext token; nothing to do");
        return Ok(());
    }
    let data = apply_edits(&doc.data, edits);
    let after = load_config_data(&data).map_err(|err| anyhow!("the converted config does not load: {err:#}"))?;
    if after.web_token_digest() != before.web_token_digest() || after.plugin_admin_token_digest() != before.plugin_admin_token_digest() {
        return Err(anyhow!("the converted config would change a token; {path} left as it was"));
    }
    write_plugin_package_file_atomic(&path, &data, true, 0o600)?;
    for field in converted {
        let _ = writeln!(stdout, "{} -> {}", field.plaintext, field.hashed);
    }
    let _ = writeln!(
        stderr,
        "{path} now keeps only the SHA-256 of these tokens. They stay valid, but this host no longer has them. Restart the service to apply."
    );
    Ok(())
}

pub fn run_token_reset_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let mut flags = FlagSet::new("token reset");
    flags.bool("web", false, "issue a new web_token");
    flags.bool("plugin-admin", false, "issue a new plugin_admin_token (this turns the plugin administration API on)");
    let Some(path) = token_cli_config_path(&mut flags, args, stderr)? else { return Ok(()) };
    let mut fields = Vec::new();
    if flags.get_bool("web") {
        fields.push(&WEB_TOKEN_FIELD);
    }
    if flags.get_bool("plugin-admin") {
        fields.push(&PLUGIN_ADMIN_TOKEN_FIELD);
    }
    if fields.is_empty() {
        return Err(anyhow!("choose the token to reset: --web, --plugin-admin or both"));
    }
    let doc = ConfigDocument::read(&path)?;
    let mut edits = Vec::new();
    let mut issued = Vec::new();
    for field in fields {
        let token = generate_management_token()?;
        let text = hashed_member_text(field, &management_token_sha256_hex(&token));
        let edit = match (doc.member(field.plaintext)?, doc.member(field.hashed)?) {
            (Some(_), Some(_)) => {
                return Err(anyhow!("{path} sets both {} and {}; remove one first", field.plaintext, field.hashed));
            }
            (Some(member), None) | (None, Some(member)) => Edit::replace(member, text),
            (None, None) => {
                // The plugin admin token goes next to the web token.
                let anchor = doc.member(WEB_TOKEN_FIELD.plaintext)?.or(doc.member(WEB_TOKEN_FIELD.hashed)?).or(doc.members.last());
                doc.insert_after(anchor, text)
            }
        };
        edits.push(edit);
        issued.push((field, token));
    }
    let data = apply_edits(&doc.data, edits);
    load_config_data(&data).map_err(|err| anyhow!("{path} with the new token does not load: {err:#}"))?;
    write_plugin_package_file_atomic(&path, &data, true, 0o600)?;
    for (field, token) in &issued {
        let _ = writeln!(stdout, "{}: {token}", field.plaintext);
    }
    let _ = writeln!(
        stderr,
        "{path} keeps only the SHA-256: the token is not shown again. Restart the service to apply; clients that use the old token need the new one."
    );
    Ok(())
}

fn hashed_member_text(field: &TokenField, hex: &str) -> String {
    format!("\"{}\": \"{hex}\"", field.hashed)
}

#[cfg(test)]
mod tests;
