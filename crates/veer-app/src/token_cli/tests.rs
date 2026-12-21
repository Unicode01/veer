use super::*;
use crate::config::load_config;
use crate::db::test_support::TempDir;
use crate::management_token::{management_token_matches, management_token_sha256};

const KEY: &str = "0123456789abcdefghijklmnopqrstuv";
const OTHER: &str = "zyxwvutsrqponmlkjihgfedcba987654";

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

/// The key the line `api_key: <key>` of reset's output issued.
fn issued(stdout: &str) -> String {
    stdout.lines().find_map(|line| line.strip_prefix("api_key: ")).unwrap_or_else(|| panic!("no api_key in {stdout:?}")).to_string()
}

#[test]
fn hash_replaces_the_plaintext_key_and_keeps_the_rest() {
    let dir = TempDir::new();
    let path = write_config(
        &dir,
        &format!("{{\n  \"web_bind\": \"127.0.0.1\",\n  \"api_key\": \"{KEY}\",\n  \"unknown_key\": {{\"b\": 1, \"a\": [2]}},\n  \"max_workers\": 0\n}}\n"),
    );
    let (stdout, stderr, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok(), "{result:?} {stderr}");
    assert_eq!(stdout, "api_key -> api_key_sha256\n");
    let want = format!(
        "{{\n  \"web_bind\": \"127.0.0.1\",\n  \"api_key_sha256\": \"{}\",\n  \"unknown_key\": {{\"b\": 1, \"a\": [2]}},\n  \"max_workers\": 0\n}}\n",
        management_token_sha256_hex(KEY)
    );
    assert_eq!(read(&path), want);
    let cfg = load_config(&path).unwrap();
    assert!(cfg.api_key.is_empty());
    assert!(management_token_matches(cfg.api_key_digest().as_ref(), KEY));

    let (stdout, stderr, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok() && stdout.is_empty() && stderr.contains("nothing to do"), "{result:?} {stdout} {stderr}");
    assert_eq!(read(&path), want, "a second run changes nothing");
}

#[test]
fn hash_moves_the_former_names_and_drops_the_plugin_administrator_token() {
    let dir = TempDir::new();
    let path = write_config(
        &dir,
        &format!("{{\n  \"web_bind\": \"127.0.0.1\",\n  \"web_token\": \"{KEY}\",\n  \"plugin_admin_token\": \"{OTHER}\",\n  \"max_workers\": 0\n}}\n"),
    );
    let (stdout, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(stdout, "web_token -> api_key_sha256\nplugin_admin_token removed (the API key does what it did)\n");
    assert_eq!(
        read(&path),
        format!("{{\n  \"web_bind\": \"127.0.0.1\",\n  \"api_key_sha256\": \"{}\",\n  \"max_workers\": 0\n}}\n", management_token_sha256_hex(KEY))
    );

    // A hash under the former name moves too; the key stays the same.
    let path = write_config(
        &dir,
        &format!("{{\"plugin_admin_token_sha256\":\"{}\",\"web_token_sha256\":\"{}\"}}", management_token_sha256_hex(OTHER), management_token_sha256_hex(KEY)),
    );
    let (stdout, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(stdout, "plugin_admin_token_sha256 removed (the API key does what it did)\nweb_token_sha256 -> api_key_sha256\n");
    assert_eq!(read(&path), format!("{{\"api_key_sha256\": \"{}\"}}", management_token_sha256_hex(KEY)));
}

#[test]
fn hash_refuses_a_config_that_does_not_load() {
    let dir = TempDir::new();
    let text = format!("{{\"api_key\":\"{KEY}\",\"web_token\":\"{OTHER}\"}}");
    let path = write_config(&dir, &text);
    let (_, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("different keys")), "{result:?}");
    assert_eq!(read(&path), text);
}

#[test]
fn reset_issues_a_new_key_and_keeps_only_its_hash() {
    let dir = TempDir::new();
    let path = write_config(
        &dir,
        &format!("{{\n  \"web_bind\": \"127.0.0.1\",\n  \"web_token\": \"{KEY}\",\n  \"plugin_admin_token_sha256\": \"{}\",\n  \"max_workers\": 0\n}}\n", management_token_sha256_hex(OTHER)),
    );
    let (stdout, stderr, result) = run(&dir, &["token", "reset"]);
    assert!(result.is_ok(), "{result:?} {stderr}");
    assert!(stderr.contains("not shown again"), "{stderr}");
    let key = issued(&stdout);
    assert!(key.len() == 32 && key != KEY, "{stdout}");
    // In the place of the former name, indented like it.
    assert_eq!(
        read(&path),
        format!("{{\n  \"web_bind\": \"127.0.0.1\",\n  \"api_key_sha256\": \"{}\",\n  \"max_workers\": 0\n}}\n", management_token_sha256_hex(&key))
    );
    assert!(!read(&path).contains(&key), "the config holds the key");
    let cfg = load_config(&path).unwrap();
    assert!(management_token_matches(cfg.api_key_digest().as_ref(), &key));
    assert!(!management_token_matches(cfg.api_key_digest().as_ref(), KEY));

    // A hashed key is replaced in place; --web is what it was.
    let (stdout, _, result) = run(&dir, &["token", "reset", "--web"]);
    assert!(result.is_ok(), "{result:?}");
    let next = issued(&stdout);
    assert_eq!(load_config(&path).unwrap().api_key_digest(), Some(management_token_sha256(&next)));
    assert_eq!(read(&path).matches("api_key").count(), 1);
}

#[test]
fn reset_handles_compact_files_and_both_forms() {
    let dir = TempDir::new();
    let path = write_config(&dir, &format!("{{\"web_bind\":\"127.0.0.1\",\"api_key\":\"{KEY}\",\"web_token_sha256\":\"{}\"}}", management_token_sha256_hex(KEY)));
    let (stdout, _, result) = run(&dir, &["token", "reset"]);
    assert!(result.is_ok(), "{result:?}");
    let key = issued(&stdout);
    assert_eq!(read(&path), format!("{{\"web_bind\":\"127.0.0.1\",\"api_key_sha256\": \"{}\"}}", management_token_sha256_hex(&key)));

    // A config without a key (it does not load) gets one at the end.
    let path = write_config(&dir, "{\"web_bind\":\"127.0.0.1\"}");
    let (stdout, _, result) = run(&dir, &["token", "reset"]);
    assert!(result.is_ok(), "{result:?}");
    let key = issued(&stdout);
    assert_eq!(read(&path), format!("{{\"web_bind\":\"127.0.0.1\", \"api_key_sha256\": \"{}\"}}", management_token_sha256_hex(&key)));
}

#[test]
fn reset_refuses_the_plugin_administrator_token_and_ambiguous_files() {
    let dir = TempDir::new();
    let text = format!("{{\"api_key\":\"{KEY}\"}}");
    let path = write_config(&dir, &text);
    let (_, _, result) = run(&dir, &["token", "reset", "--plugin-admin"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("no plugin administrator token")), "{result:?}");
    assert_eq!(read(&path), text);

    let text = format!("{{\"web_token\":\"{KEY}\",\"web_token\":\"{OTHER}\"}}");
    let path = write_config(&dir, &text);
    let (_, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("more than once")), "{result:?}");
    assert_eq!(read(&path), text);

    // The daemon reads keys without case, so the commands do too.
    let text = format!("{{\"WEB_TOKEN\":\"{KEY}\",\"web_token\":\"{OTHER}\"}}");
    let path = write_config(&dir, &text);
    let (_, _, result) = run(&dir, &["token", "reset"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("more than once")), "{result:?}");
    assert_eq!(read(&path), text);
    let path = write_config(&dir, &format!("{{\"Web_Token\":\"{KEY}\"}}"));
    let (stdout, _, result) = run(&dir, &["token", "hash"]);
    assert!(result.is_ok() && stdout == "Web_Token -> api_key_sha256\n", "{result:?} {stdout}");
    assert_eq!(read(&path), format!("{{\"api_key_sha256\": \"{}\"}}", management_token_sha256_hex(KEY)));

    let path = write_config(&dir, "[1]");
    let (_, _, result) = run(&dir, &["token", "reset"]);
    assert!(result.as_ref().is_err_and(|err| format!("{err:#}").contains("not a JSON object")), "{result:?}");
    assert_eq!(read(&path), "[1]");
}

#[test]
fn usage_and_unknown_subcommands() {
    let dir = TempDir::new();
    let (stdout, _, result) = run(&dir, &["token", "help"]);
    assert!(result.is_ok() && stdout.contains("veer token reset") && stdout.contains("API Key"), "{stdout}");
    let (_, stderr, result) = run(&dir, &["token", "rotate"]);
    assert!(result.is_err() && stderr.contains("Usage:"), "{result:?}");
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    assert!(!run_token_cli(&["tls".to_string()], &mut stdout, &mut stderr).0);
}
