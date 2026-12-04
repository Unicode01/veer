use super::*;
use crate::config::load_config;
use crate::db::test_support::TempDir;
use crate::management_token::{management_token_matches, management_token_sha256};

const WEB: &str = "0123456789abcdefghijklmnopqrstuv";
const ADMIN: &str = "zyxwvutsrqponmlkjihgfedcba987654";

fn run(dir: &TempDir, items: &[&str]) -> (String, String, Result<()>) {
    let mut args: Vec<String> = items.iter().map(|s| s.to_string()).collect();
    args.push("--install-dir".to_string());
    args.push(dir.0.to_string_lossy().into_owned());
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let (handled, result) = run_token_cli(&args, &mut stdout, &mut stderr);
    assert!(handled, "{items:?} not handled");
    (String::from_utf8_lossy(&stdout).into_owned(), String::from_utf8_lossy(&stderr).into_owned(), result)
}

fn write_config(dir: &TempDir, text: &str) -> String {
    let path = dir.join("config.json");
    std::fs::write(&path, text).unwrap();
    path
}

fn read(path: &str) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// The token each line `name: token` of reset's output issued.
fn issued(stdout: &str, name: &str) -> String {
    let prefix = format!("{name}: ");
    stdout.lines().find_map(|line| line.strip_prefix(&prefix)).unwrap_or_else(|| panic!("no {name} in {stdout:?}")).to_string()
}

#[test]
fn hash_replaces_plaintext_tokens_and_keeps_the_rest() {
    let dir = TempDir::new();
    let path = write_config(
        &dir,
        &format!(
            "{{\n  \"web_bind\": \"127.0.0.1\",\n  \"web_token\": \"{WEB}\",\n  \"plugin_admin_token\": \"{ADMIN}\",\n  \"unknown_key\": {{\"b\": 1, \"a\": [2]}},\n  \"max_workers\": 0\n}}\n"
        ),
    );
    let (stdout, stderr, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok(), "{result:?} {stderr}");
    assert_eq!(stdout, "web_token -> web_token_sha256\nplugin_admin_token -> plugin_admin_token_sha256\n");
    let want = format!(
        "{{\n  \"web_bind\": \"127.0.0.1\",\n  \"web_token_sha256\": \"{}\",\n  \"plugin_admin_token_sha256\": \"{}\",\n  \"unknown_key\": {{\"b\": 1, \"a\": [2]}},\n  \"max_workers\": 0\n}}\n",
        management_token_sha256_hex(WEB),
        management_token_sha256_hex(ADMIN)
    );
    assert_eq!(read(&path), want);
    let cfg = load_config(&path).unwrap();
    assert!(cfg.web_token.is_empty() && cfg.plugin_admin_token.is_empty());
    assert!(management_token_matches(cfg.web_token_digest().as_ref(), WEB));
    assert!(management_token_matches(cfg.plugin_admin_token_digest().as_ref(), ADMIN));
    assert!(cfg.plugin_admin_api_enabled());

    let (stdout, stderr, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok() && stdout.is_empty() && stderr.contains("nothing to do"), "{result:?} {stdout} {stderr}");
    assert_eq!(read(&path), want, "a second run changes nothing");
}

#[test]
fn hash_leaves_a_disabled_plugin_admin_token_alone() {
    let dir = TempDir::new();
    let path = write_config(&dir, &format!("{{\"web_token\":\"{WEB}\",\"plugin_admin_token\":\"\"}}"));
    let (stdout, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(stdout, "web_token -> web_token_sha256\n");
    assert_eq!(read(&path), format!("{{\"web_token_sha256\": \"{}\",\"plugin_admin_token\":\"\"}}", management_token_sha256_hex(WEB)));
    assert!(!load_config(&path).unwrap().plugin_admin_api_enabled());
}

#[test]
fn hash_refuses_a_config_that_does_not_load() {
    let dir = TempDir::new();
    let text = format!("{{\"web_token\":\"{WEB}\",\"plugin_admin_token\":\"{WEB}\"}}");
    let path = write_config(&dir, &text);
    let (_, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("must differ")), "{result:?}");
    assert_eq!(read(&path), text);
}

#[test]
fn reset_issues_new_tokens_and_keeps_only_their_hash() {
    let dir = TempDir::new();
    let path = write_config(&dir, &format!("{{\n  \"web_bind\": \"127.0.0.1\",\n  \"web_token\": \"{WEB}\",\n  \"max_workers\": 0\n}}\n"));
    let (stdout, stderr, result) = run(&dir, &["token", "reset", "--web", "--plugin-admin"]);
    assert!(result.is_ok(), "{result:?} {stderr}");
    assert!(stderr.contains("not shown again"), "{stderr}");
    let web = issued(&stdout, "web_token");
    let admin = issued(&stdout, "plugin_admin_token");
    assert!(web.len() == 32 && admin.len() == 32 && web != admin && web != WEB, "{stdout}");
    // The admin token goes in after the web token, indented like it.
    assert_eq!(
        read(&path),
        format!(
            "{{\n  \"web_bind\": \"127.0.0.1\",\n  \"web_token_sha256\": \"{}\",\n  \"plugin_admin_token_sha256\": \"{}\",\n  \"max_workers\": 0\n}}\n",
            management_token_sha256_hex(&web),
            management_token_sha256_hex(&admin)
        )
    );
    let text = read(&path);
    assert!(!text.contains(&web) && !text.contains(&admin), "the config holds a token");
    let cfg = load_config(&path).unwrap();
    assert!(management_token_matches(cfg.web_token_digest().as_ref(), &web));
    assert!(!management_token_matches(cfg.web_token_digest().as_ref(), WEB));
    assert_eq!(cfg.plugin_admin_token_digest(), Some(management_token_sha256(&admin)));

    // A hashed token is replaced in place; the other one stays.
    let (stdout, _, result) = run(&dir, &["token", "reset", "--plugin-admin"]);
    assert!(result.is_ok(), "{result:?}");
    let next = issued(&stdout, "plugin_admin_token");
    let cfg = load_config(&path).unwrap();
    assert_eq!(cfg.plugin_admin_token_digest(), Some(management_token_sha256(&next)));
    assert!(management_token_matches(cfg.web_token_digest().as_ref(), &web));
    assert_eq!(read(&path).matches("plugin_admin_token").count(), 1);
}

#[test]
fn reset_replaces_a_disabled_plugin_admin_token_and_handles_compact_files() {
    let dir = TempDir::new();
    let path = write_config(&dir, &format!("{{\"web_token\":\"{WEB}\",\"plugin_admin_token\":\"\"}}"));
    let (stdout, _, result) = run(&dir, &["token", "reset", "--plugin-admin"]);
    assert!(result.is_ok(), "{result:?}");
    let admin = issued(&stdout, "plugin_admin_token");
    assert_eq!(read(&path), format!("{{\"web_token\":\"{WEB}\",\"plugin_admin_token_sha256\": \"{}\"}}", management_token_sha256_hex(&admin)));

    let path = write_config(&dir, &format!("{{\"web_token\":\"{WEB}\"}}"));
    let (stdout, _, result) = run(&dir, &["token", "reset", "--plugin-admin"]);
    assert!(result.is_ok(), "{result:?}");
    let admin = issued(&stdout, "plugin_admin_token");
    assert_eq!(read(&path), format!("{{\"web_token\":\"{WEB}\", \"plugin_admin_token_sha256\": \"{}\"}}", management_token_sha256_hex(&admin)));
    assert!(load_config(&path).unwrap().plugin_admin_api_enabled());
}

#[test]
fn reset_refuses_ambiguous_or_missing_choices() {
    let dir = TempDir::new();
    let text = format!("{{\"web_token\":\"{WEB}\",\"web_token_sha256\":\"{}\"}}", management_token_sha256_hex(ADMIN));
    let path = write_config(&dir, &text);
    let (_, _, result) = run(&dir, &["token", "reset"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("--web, --plugin-admin")), "{result:?}");
    let (_, _, result) = run(&dir, &["token", "reset", "--web"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("sets both")), "{result:?}");
    assert_eq!(read(&path), text);

    let text = format!("{{\"web_token\":\"{WEB}\",\"web_token\":\"{ADMIN}\"}}");
    let path = write_config(&dir, &text);
    let (_, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("more than once")), "{result:?}");
    assert_eq!(read(&path), text);

    // The daemon reads keys without case, so the commands do too.
    let text = format!("{{\"WEB_TOKEN\":\"{WEB}\",\"web_token\":\"{ADMIN}\"}}");
    let path = write_config(&dir, &text);
    let (_, _, result) = run(&dir, &["token", "reset", "--web"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("more than once")), "{result:?}");
    assert_eq!(read(&path), text);
    let path = write_config(&dir, &format!("{{\"Web_Token\":\"{WEB}\"}}"));
    let (stdout, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok() && stdout == "web_token -> web_token_sha256
", "{result:?} {stdout}");
    assert_eq!(read(&path), format!("{{\"web_token_sha256\": \"{}\"}}", management_token_sha256_hex(WEB)));

    let path = write_config(&dir, "[1]");
    let (_, _, result) = run(&dir, &["token", "reset", "--web"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("not a JSON object")), "{result:?}");
    assert_eq!(read(&path), "[1]");
}

#[test]
fn usage_and_unknown_subcommands() {
    let dir = TempDir::new();
    let (stdout, _, result) = run(&dir, &["token", "help"]);
    assert!(result.is_ok() && stdout.contains("veer token reset"), "{stdout}");
    let (_, stderr, result) = run(&dir, &["token", "rotate"]);
    assert!(result.is_err() && stderr.contains("Usage:"), "{result:?}");
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    assert!(!run_token_cli(&["tls".to_string()], &mut stdout, &mut stderr).0);
}
