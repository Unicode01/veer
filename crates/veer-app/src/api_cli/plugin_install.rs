//! `veer plugin install|updates|update|history|rollback|uninstall|repos|reload`:
//! what only root on the host does. Over the network the API reads what is
//! installed and controls it, and never changes which plugin code runs
//! here (see [`crate::api_plugin_install_policy`]); these commands reach
//! the same routes through the local socket.
//!
//! Installing, updating and rolling back stage first, print what the
//! package is and asks for (signature, permissions, dependencies), and
//! apply after a `y` on standard input or with `--yes`.

use super::*;

/// The commands of this module.
pub const PLUGIN_INSTALL_COMMANDS: &[&str] = &["install", "updates", "update", "history", "rollback", "uninstall", "repos", "reload"];

pub const PLUGIN_INSTALL_USAGE: &str = "  veer plugin install FILE [--yes] [--remember-publisher]
                                           install or update from a .veerpkg/.tar.gz
  veer plugin install --repository REPO PLUGIN[@VERSION] [--yes] [--remember-publisher]
                                           install from a plugin repository
  veer plugin updates                      plugins that follow a repository
  veer plugin update ID [--yes]            update a plugin from its repository
  veer plugin history ID                   versions this host kept of a plugin
  veer plugin rollback ID HISTORY_ID [--yes]
  veer plugin uninstall ID [--purge-data] [--force] [--yes]
  veer plugin reload [ID...]               apply changes in the plugins directory
  veer plugin repos [list]                 plugin repositories
  veer plugin repos add ID --metadata-url URL --targets-url URL --root FILE
                        [--name NAME] [--channel stable|preview]
  veer plugin repos refresh ID
  veer plugin repos remove ID
";

pub(super) fn run_plugin_install(sub: &str, args: &CliArgs, client: &Client, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    match sub {
        "install" => {
            args.only(&["repository"])?;
            args.no_more_args(1)?;
            let stages = match args.value("repository") {
                Some(repository) => {
                    let target = args.arg(0, "the plugin id")?;
                    let (plugin, version) = target.split_once('@').unwrap_or((target, ""));
                    repository_plan(client, repository, plugin, version, out)?
                }
                None => {
                    let path = args.arg(0, "the package file")?;
                    if path == "-" {
                        bail!("give the package as a file: standard input answers the confirmation");
                    }
                    let package = std::fs::read(path).map_err(|err| anyhow!(veer_gocompat::os::path_error("open", path, &err)))?;
                    vec![raw_json(client, "POST", "/api/plugin-packages/stage", &package)?]
                }
            };
            review_and_apply(args, client, &stages, stdin, out)
        }
        "updates" => {
            args.only(&[])?;
            args.no_more_args(0)?;
            let value = client.json("GET", "/api/plugin-repositories/updates", None)?;
            if args.switch("json") {
                return print_json(out, &value);
            }
            let rows: Vec<Vec<String>> = records(value)
                .iter()
                .map(|u| {
                    let mut status = text(u, "status");
                    if u.get("hold").and_then(Value::as_bool) == Some(true) {
                        status.push_str(" (held)");
                    }
                    vec![text(u, "plugin_id"), or_dash(text(u, "current_version")), or_dash(text(u, "available_version")), or_dash(text(u, "repository_id")), status, text(u, "reason")]
                })
                .collect();
            print_table(out, &["PLUGIN", "CURRENT", "AVAILABLE", "REPOSITORY", "STATUS", "REASON"], &rows)
        }
        "update" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            let id = args.arg(0, "the plugin id")?;
            let updates = records(client.json("GET", "/api/plugin-repositories/updates", None)?);
            let Some(update) = updates.iter().find(|u| text(u, "plugin_id") == id) else {
                bail!("plugin {} follows no repository (veer plugin updates lists those that do)", quote(id));
            };
            let target = update.get("target").filter(|t| t.is_object());
            if text(update, "status") != "update_available" || target.is_none() {
                let reason = text(update, "reason");
                writeln!(out, "plugin {id}: {}{}", text(update, "status"), if reason.is_empty() { String::new() } else { format!(" ({reason})") })?;
                return Ok(());
            }
            let version = target.map(|t| text(t, "version")).unwrap_or_default();
            let stages = repository_plan(client, &text(update, "repository_id"), id, &version, out)?;
            review_and_apply(args, client, &stages, stdin, out)
        }
        "history" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            let id = args.arg(0, "the plugin id")?;
            let value = client.json("GET", &format!("/api/plugin-packages/history?plugin_id={}", query_escape(id)), None)?;
            if args.switch("json") {
                return print_json(out, &value);
            }
            let rows: Vec<Vec<String>> = records(value).iter().map(|h| vec![text(h, "id"), text(h, "version"), text(h, "created_at"), text(h, "reason")]).collect();
            print_table(out, &["HISTORY ID", "VERSION", "CREATED", "REASON"], &rows)
        }
        "rollback" => {
            args.only(&[])?;
            args.no_more_args(2)?;
            let id = args.arg(0, "the plugin id")?;
            let history = args.arg(1, "the history id (veer plugin history lists them)")?;
            let stage = client.json("POST", "/api/plugin-packages/rollback", Some(&json!({"plugin_id": id, "history_id": history})))?;
            review_and_apply(args, client, &[stage], stdin, out)
        }
        "uninstall" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            let id = args.arg(0, "the plugin id")?;
            let (purge, force) = (args.switch("purge-data"), args.switch("force"));
            let mut question = format!("Uninstall plugin {id}");
            if purge {
                question.push_str(" and delete its data (records, files, secrets)");
            }
            if force {
                question.push_str(", even though other plugins depend on it");
            }
            confirm(args, stdin, out, &format!("{question}?"))?;
            let answer = client.json("POST", "/api/plugin-packages/uninstall", Some(&json!({"plugin_id": id, "force": force, "purge_data": purge})))?;
            report_operation(out, args, &answer)
        }
        "repos" => run_repos(args, client, out),
        "reload" => {
            args.only(&[])?;
            let body = (!args.positional.is_empty()).then(|| json!({"plugin_ids": args.positional}));
            let catalog = client.json("POST", "/api/plugins/reload", body.as_ref())?;
            if args.switch("json") {
                return print_json(out, &catalog);
            }
            let waiting: Vec<String> = catalog
                .pointer("/hot_reload/updates")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|u| text(u, "plugin_id"))
                .filter(|id| !id.is_empty())
                .collect();
            if args.positional.is_empty() {
                writeln!(out, "applied the changes in the plugins directory")?;
            } else {
                writeln!(out, "applied the changes of {}", args.positional.join(", "))?;
            }
            if !waiting.is_empty() {
                writeln!(out, "still waiting: {}", waiting.join(", "))?;
            }
            Ok(())
        }
        other => bail!("unknown plugin command {}", quote(other)),
    }
}

fn run_repos(args: &CliArgs, client: &Client, out: &mut dyn Write) -> Result<()> {
    match args.positional.first().map(String::as_str).unwrap_or("list") {
        "list" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            let value = client.json("GET", "/api/plugin-repositories", None)?;
            if args.switch("json") {
                return print_json(out, &value);
            }
            let rows: Vec<Vec<String>> = records(value)
                .iter()
                .map(|r| vec![text(r, "id"), text(r, "channel"), or_dash(text(r, "target_count")), or_dash(text(r, "last_refresh_at")), text(r, "metadata_url"), text(r, "last_refresh_error")])
                .collect();
            print_table(out, &["ID", "CHANNEL", "TARGETS", "REFRESHED", "METADATA", "ERROR"], &rows)
        }
        "add" => {
            args.only(&["name", "metadata-url", "targets-url", "channel", "root"])?;
            args.no_more_args(2)?;
            let id = args.arg(1, "the repository id")?;
            let required = |flag: &str| args.value(flag).filter(|v| !v.trim().is_empty()).ok_or_else(|| anyhow!("--{flag} is required"));
            let (metadata, targets, root_path) = (required("metadata-url")?, required("targets-url")?, required("root")?);
            let root_bytes = std::fs::read(root_path).map_err(|err| anyhow!(veer_gocompat::os::path_error("open", root_path, &err)))?;
            let root: Value = serde_json::from_slice(&root_bytes).map_err(|err| anyhow!("{root_path}: not JSON: {err} (give the repository's metadata/root.json)"))?;
            let body = json!({
                "id": id,
                "name": args.value("name").unwrap_or(id),
                "metadata_url": metadata,
                "targets_url": targets,
                "channel": args.value("channel").unwrap_or("stable"),
                "root": root,
            });
            let answer = client.json("POST", "/api/plugin-repositories", Some(&body))?;
            if args.switch("json") {
                return print_json(out, &answer);
            }
            writeln!(out, "added repository {id}; veer plugin repos refresh {id} reads its plugins")?;
            Ok(())
        }
        "refresh" => {
            args.only(&[])?;
            args.no_more_args(2)?;
            let id = args.arg(1, "the repository id")?;
            let answer = client.json("POST", "/api/plugin-repositories/refresh", Some(&json!({"repository_id": id})))?;
            if args.switch("json") {
                return print_json(out, &answer);
            }
            let targets = answer.get("targets").and_then(Value::as_array).map(Vec::len).unwrap_or_default();
            writeln!(out, "refreshed repository {id}: {targets} plugin versions")?;
            Ok(())
        }
        "remove" => {
            args.only(&[])?;
            args.no_more_args(2)?;
            let id = args.arg(1, "the repository id")?;
            let answer = client.json("DELETE", "/api/plugin-repositories", Some(&json!({"id": id})))?;
            report_change(out, args, &answer, &format!("removed repository {id}"))
        }
        other => bail!("unknown repos command {} (list, add, refresh, remove)", quote(other)),
    }
}

/// A call with a raw body (a package), answered with JSON.
fn raw_json(client: &Client, method: &str, path: &str, body: &[u8]) -> Result<Value> {
    let response = client.transport.call(method, path, Some(body))?;
    if response.status >= 400 {
        return Err(api_error(method, path, &response));
    }
    serde_json::from_slice(&response.body).map_err(|err| anyhow!("{method} {path}: the answer is not JSON: {err}"))
}

/// The stages a repository installation needs (the plugin and what it
/// depends on); the versions already here are reused.
fn repository_plan(client: &Client, repository: &str, plugin: &str, version: &str, out: &mut dyn Write) -> Result<Vec<Value>> {
    let plan = client.json("POST", "/api/plugin-repositories/plan", Some(&json!({"repository_id": repository, "plugin_id": plugin, "version": version})))?;
    for reused in plan.get("reused").and_then(Value::as_array).into_iter().flatten() {
        writeln!(out, "already installed: {} {}", text(reused, "plugin_id"), text(reused, "version"))?;
    }
    Ok(plan.get("stages").and_then(Value::as_array).cloned().unwrap_or_default())
}

fn review_and_apply(args: &CliArgs, client: &Client, stages: &[Value], stdin: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    if stages.is_empty() {
        writeln!(out, "nothing to install")?;
        return Ok(());
    }
    if !args.switch("json") || !args.switch("yes") {
        for stage in stages {
            write_stage_review(out, stage)?;
        }
    }
    let question = match stages {
        [stage] => format!("Apply {} {}?", text(stage, "plugin_id"), text(stage, "version")),
        _ => format!("Apply these {} packages together?", stages.len()),
    };
    confirm(args, stdin, out, &question)?;
    let remember = args.switch("remember-publisher");
    let approvals: Vec<Value> = stages.iter().map(|stage| approval(stage, remember)).collect();
    let answer = match approvals.as_slice() {
        [one] => client.json("POST", "/api/plugin-packages/apply", Some(one))?,
        _ => client.json("POST", "/api/plugin-packages/apply-batch", Some(&json!({"stages": approvals})))?,
    };
    report_operation(out, args, &answer)
}

/// What the review approves: the privileges it showed, an unsigned
/// package, a publisher not trusted yet (remembered only when asked).
fn approval(stage: &Value, remember: bool) -> Value {
    let flag = |field: &str| stage.get(field).and_then(Value::as_bool).unwrap_or(false);
    let (signed, trusted) = (flag("signed"), flag("trusted"));
    let additions = stage.get("privilege_additions").and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    json!({
        "stage_id": text(stage, "id"),
        "approved_privilege_digest": if additions { text(stage, "privilege_digest") } else { String::new() },
        "approve_unsigned": !signed && !trusted,
        "approve_publisher": signed && !trusted,
        "remember_publisher": remember && signed && !trusted && text(stage, "publisher_status") == "unknown",
    })
}

fn signature_text(stage: &Value) -> String {
    let signer = || {
        let (name, id) = (text(stage, "signer_name"), text(stage, "signer_id"));
        match (name.is_empty(), id.is_empty()) {
            (false, false) => format!("{name} ({id})"),
            (true, false) => id,
            _ => name,
        }
    };
    if !text(stage, "history_id").is_empty() {
        return "verified copy from this host's history".into();
    }
    if text(stage, "trust_source") == "tuf" {
        return format!("verified by repository {}", text(stage, "repository_id"));
    }
    if stage.get("signed").and_then(Value::as_bool) != Some(true) {
        return "UNSIGNED: nothing vouches for where this package comes from".into();
    }
    if stage.get("trusted").and_then(Value::as_bool) == Some(true) {
        return format!("signed by {}, a trusted publisher", signer());
    }
    match text(stage, "publisher_status").as_str() {
        "revoked" => format!("signed by {}, a REVOKED publisher", signer()),
        "scope_mismatch" => format!("signed by {}, outside what this publisher is trusted for", signer()),
        _ => format!("signed by {}, a publisher seen for the first time: compare the key with the publisher's", signer()),
    }
}

fn list_text(stage: &Value, field: &str, item: impl Fn(&Value) -> String) -> String {
    let items: Vec<String> = stage.get(field).and_then(Value::as_array).into_iter().flatten().map(item).filter(|s| !s.is_empty()).collect();
    items.join(", ")
}

fn write_stage_review(out: &mut dyn Write, stage: &Value) -> Result<()> {
    let (id, version, existing) = (text(stage, "plugin_id"), text(stage, "version"), text(stage, "existing_version"));
    let change = if existing.is_empty() {
        format!("{version} (new)")
    } else if existing == version {
        format!("{version} (again)")
    } else {
        format!("{existing} -> {version}")
    };
    writeln!(out, "plugin {id} {change}")?;
    let mut line = |label: &str, value: String| -> Result<()> {
        if !value.is_empty() {
            writeln!(out, "  {label:<17}{value}")?;
        }
        Ok(())
    };
    line("name", text(stage, "name"))?;
    line("signature", signature_text(stage))?;
    line("runs as", [text(stage, "execution_tier"), text(stage, "stability")].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(", "))?;
    let plain = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let permissions = list_text(stage, "permissions", plain);
    line("permissions", if permissions.is_empty() { "none".into() } else { permissions })?;
    line("NEW permissions", list_text(stage, "privilege_additions", plain))?;
    let relation = |v: &Value| {
        let mut text_ = text(v, "id");
        let version = text(v, "version");
        if !version.is_empty() {
            text_.push_str(&format!(" {version}"));
        }
        if v.get("optional").and_then(Value::as_bool) == Some(true) {
            text_.push_str(" (optional)");
        }
        text_
    };
    line("needs", list_text(stage, "dependencies", relation))?;
    line("conflicts with", list_text(stage, "conflicts", relation))?;
    line("also affects", list_text(stage, "affected_plugins", plain))?;
    Ok(())
}

fn report_operation(out: &mut dyn Write, args: &CliArgs, answer: &Value) -> Result<()> {
    if args.switch("json") {
        return print_json(out, answer);
    }
    let results: Vec<&Value> = match answer.get("plugins").and_then(Value::as_array) {
        Some(plugins) => plugins.iter().collect(),
        None => vec![answer],
    };
    for result in results {
        let version = text(result, "version");
        let operation = match text(result, "operation").as_str() {
            "" => "done".to_string(),
            op => op.to_string(),
        };
        writeln!(out, "{operation} {}{}", text(result, "plugin_id"), if version.is_empty() { String::new() } else { format!(" {version}") })?;
        if result.get("probation").is_some_and(|p| p.is_object()) {
            writeln!(out, "  watched for 10 minutes: repeated crashes put the previous version back")?;
        }
        for warning in result.get("warnings").and_then(Value::as_array).into_iter().flatten() {
            writeln!(out, "  warning: {}", warning.as_str().unwrap_or_default())?;
        }
    }
    Ok(())
}

/// `--yes`, or a `y` on standard input.
fn confirm(args: &CliArgs, stdin: &mut dyn Read, out: &mut dyn Write, question: &str) -> Result<()> {
    if args.switch("yes") {
        return Ok(());
    }
    write!(out, "{question} [y/N] ")?;
    out.flush()?;
    let (mut answer, mut byte, mut line_ended) = (Vec::new(), [0u8; 1], false);
    while stdin.read(&mut byte)? == 1 {
        if byte[0] == b'\n' {
            line_ended = true;
            break;
        }
        answer.push(byte[0]);
    }
    if !line_ended {
        // No terminal echoed a line end (end of input).
        writeln!(out)?;
    }
    match String::from_utf8_lossy(&answer).trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(()),
        _ => bail!("not confirmed: nothing was changed (answer y, or pass --yes)"),
    }
}
