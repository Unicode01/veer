//! `veer token create|list|revoke`: the read-only API keys
//! (crate::read_only_keys) of the running daemon.

use super::*;

/// The `veer token` commands of this file.
pub const TOKEN_KEY_COMMANDS: &[&str] = &["create", "list", "revoke"];

const KEYS_PATH: &str = "/api/settings/read-only-keys";

/// `veer token <TOKEN_KEY_COMMANDS>`.
pub fn run_token_key_cli(sub: &str, rest: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> Result<()> {
    let parsed = CliArgs::parse(rest)?;
    if parsed.switch("help") || rest.first().is_some_and(|word| word == "help") {
        crate::token_cli::write_token_cli_usage(stdout);
        return Ok(());
    }
    run_token_key_command_with(sub, &parsed, &socket_transport(&parsed)?, stdout, stderr)
}

/// The same with an injected transport (tests).
pub fn run_token_key_command_with(sub: &str, args: &CliArgs, transport: &dyn ApiTransport, out: &mut dyn Write, note: &mut dyn Write) -> Result<()> {
    let client = Client { transport };
    args.only(&[])?;
    match sub {
        "create" => {
            let name = args.arg(0, "a name for the key")?;
            args.no_more_args(1)?;
            let made = client.json("POST", KEYS_PATH, Some(&json!({ "name": name })))?;
            if args.switch("json") {
                return print_json(out, &made);
            }
            writeln!(out, "read_only_key: {}", text(&made, "key"))?;
            writeln!(note, "This key only reads status, statistics and configuration lists. It is not shown again; revoke it with veer token revoke {}.", text(&made, "id"))?;
            Ok(())
        }
        "list" => {
            args.no_more_args(0)?;
            let value = client.json("GET", KEYS_PATH, None)?;
            if args.switch("json") {
                return print_json(out, &value);
            }
            let rows: Vec<Vec<String>> = keys_of(&value).iter().map(|key| vec![text(key, "id"), text(key, "created_at"), text(key, "name")]).collect();
            if rows.is_empty() {
                writeln!(note, "There are no read-only keys; make one with veer token create NAME.")?;
                return Ok(());
            }
            print_table(out, &["ID", "CREATED", "NAME"], &rows)
        }
        "revoke" => {
            let which = args.arg(0, "the name or id of the key")?;
            args.no_more_args(1)?;
            let keys = keys_of(&client.json("GET", KEYS_PATH, None)?);
            // The id first: a name may look like the id of another key, and an
            // id must reach its own key whatever the others are called.
            let named = |key: &&Value| text(key, "name").to_lowercase() == which.trim().to_lowercase();
            let key = keys.iter().find(|key| text(key, "id") == which).or_else(|| keys.iter().find(named));
            let key = key.ok_or_else(|| anyhow!("there is no read-only key {}; veer token list shows them", quote(which)))?;
            let left = client.json("DELETE", &format!("{KEYS_PATH}/{}", path_segment(&text(key, "id"), "key id")?), None)?;
            if args.switch("json") {
                return print_json(out, &left);
            }
            writeln!(out, "read-only key {} revoked: requests with it are refused from now on", quote(&text(key, "name")))?;
            Ok(())
        }
        other => bail!("unknown token command {}", quote(other)),
    }
}

fn keys_of(value: &Value) -> Vec<Value> {
    value.get("keys").and_then(Value::as_array).cloned().unwrap_or_default()
}
