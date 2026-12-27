//! The daemon commands against the real routes, served in-process through
//! the local socket's chain.

use std::sync::{Arc, Mutex};

use super::*;
use crate::api::build_api_handlers;
use crate::api_read_only::ReadOnlyMode;
use crate::db::test_support::{open_test_db, TempDir, TestDb};
use crate::gohttp::server::UnixPeer;
use crate::gohttp::{BoxHandler, Request, ResponseWriter};
use crate::model::Config;
use crate::procmgr::ProcessManager;
use crate::web_auth::{new_web_auth, WebAuthOptions};

/// Calls the local chain like the socket does, as root.
struct InProcess {
    handler: BoxHandler,
}

impl ApiTransport for InProcess {
    fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<ApiResponse> {
        let mut req = Request::new(method, path, body.unwrap_or_default().to_vec());
        req.remote_addr = "unix".into();
        if body.is_some() {
            req.header.set("Content-Type", "application/json");
        }
        req.ctx = req.ctx.with_value(Arc::new(UnixPeer { uid: 0, gid: 0, pid: Some(1) }));
        let mut w = ResponseWriter::for_request(&req);
        self.handler.serve_http(&mut w, &mut req);
        let mut headers = Vec::new();
        let flag = w.result_header().get(READ_ONLY_HEADER).to_string();
        if !flag.is_empty() {
            headers.push((READ_ONLY_HEADER.to_string(), flag));
        }
        Ok(ApiResponse { status: w.code(), headers, body: w.body().to_vec() })
    }
}

struct Fixture {
    _dir: TempDir,
    transport: InProcess,
    _db: TestDb,
}

fn fixture() -> Fixture {
    let dir = TempDir::new();
    let cfg = Arc::new(Config { web_bind: "127.0.0.1".into(), web_port: 8080, api_key: "cli-test-token".into(), ..Default::default() });
    let db = open_test_db();
    let pm = Arc::new(ProcessManager::bare());
    let auth = Arc::new(new_web_auth(Arc::clone(&cfg), Some(db.db.clone()), None, WebAuthOptions::default()));
    let mode = ReadOnlyMode::in_dir(&dir.0.to_string_lossy());
    let handlers = build_api_handlers(cfg, Some(db.db.clone()), Some(pm), auth, Some(mode), None);
    Fixture { _dir: dir, transport: InProcess { handler: handlers.local }, _db: db }
}

fn strings(words: &[&str]) -> Vec<String> {
    words.iter().map(|w| w.to_string()).collect()
}

fn run_on(transport: &dyn ApiTransport, words: &[&str]) -> Result<String> {
    let mut out = Vec::new();
    run_into(transport, words, &mut out)?;
    Ok(String::from_utf8(out).unwrap())
}

fn run_into(transport: &dyn ApiTransport, words: &[&str], out: &mut Vec<u8>) -> Result<()> {
    let args = CliArgs::parse(&strings(&words[1..]))?;
    if words[0] == "plugin" {
        let sub = args.positional.first().cloned().unwrap_or_default();
        let rest = CliArgs::parse(&strings(&words[2..]))?;
        run_plugin_api_command_with(&sub, &rest, transport, &mut std::io::empty(), out)
    } else {
        run_api_command_with(words[0], &args, transport, &mut std::io::empty(), out)
    }
}

/// What a command that fails has printed before, and its error.
fn printed_and_failed(transport: &dyn ApiTransport, words: &[&str]) -> (Value, String) {
    let mut out = Vec::new();
    let failed = run_into(transport, words, &mut out).expect_err("an error");
    (serde_json::from_slice(&out).unwrap(), format!("{failed:#}"))
}

fn run(f: &Fixture, words: &[&str]) -> Result<String> {
    run_on(&f.transport, words)
}

fn err(result: Result<String>) -> String {
    format!("{:#}", result.expect_err("an error"))
}

#[test]
fn flags_go_anywhere() {
    let args = CliArgs::parse(&strings(&["update", "--set", "a=1", "7", "--set=b=x y", "-d", "{}", "--json", "--", "--not-a-flag"])).unwrap();
    assert_eq!(args.positional, vec!["update", "7", "--not-a-flag"]);
    assert_eq!(args.values("set"), vec!["a=1", "b=x y"]);
    assert_eq!(args.value("data"), Some("{}"));
    assert!(args.switch("json") && !args.switch("help"));
    assert_eq!(format!("{:#}", CliArgs::parse(&strings(&["--bogus"])).unwrap_err()), "unknown flag \"--bogus\"");
    assert_eq!(format!("{:#}", CliArgs::parse(&strings(&["--set"])).unwrap_err()), "flag --set needs a value");
    assert_eq!(format!("{:#}", CliArgs::parse(&strings(&["--json=1"])).unwrap_err()), "flag --json takes no value");
    // A lone dash is an argument (standard input).
    assert_eq!(CliArgs::parse(&strings(&["-"])).unwrap().positional, vec!["-"]);
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn a_rule_goes_through_its_whole_life() {
    let f = fixture();
    assert_eq!(run(&f, &["rule", "list"]).unwrap(), "ID  ON  PROTO  IN  OUT  TAG  STATUS  REMARK\n");
    let added = run(&f, &["rule", "add", "--set", "in_ip=0.0.0.0", "--set", "in_port=8080", "--set", "out_ip=192.0.2.10", "--set", "out_port=80", "--set", "remark=123"]).unwrap();
    assert_eq!(added, "added rule 1\n");
    let shown: Value = serde_json::from_str(&run(&f, &["rule", "show", "1"]).unwrap()).unwrap();
    assert_eq!((shown["in_port"].as_i64(), shown["remark"].as_str(), shown["enabled"].as_bool()), (Some(8080), Some("123"), Some(true)), "{shown}");
    let list = run(&f, &["rule"]).unwrap();
    assert!(list.lines().nth(1).unwrap().starts_with("1   on  tcp    0.0.0.0:8080  192.0.2.10:80"), "{list}");

    // update changes only what it is given.
    assert_eq!(run(&f, &["rule", "update", "1", "--set", "out_port=81", "--set", "tag=web"]).unwrap(), "updated rule 1\n");
    let shown: Value = serde_json::from_str(&run(&f, &["rule", "show", "1"]).unwrap()).unwrap();
    assert_eq!((shown["in_port"].as_i64(), shown["out_port"].as_i64(), shown["tag"].as_str(), shown["remark"].as_str()), (Some(8080), Some(81), Some("web"), Some("123")));

    assert_eq!(run(&f, &["rule", "disable", "1"]).unwrap(), "disabled rule 1\n");
    assert_eq!(run(&f, &["rule", "disable", "1"]).unwrap(), "disabled rule 1\n");
    let shown: Value = serde_json::from_str(&run(&f, &["rule", "show", "1"]).unwrap()).unwrap();
    assert_eq!(shown["enabled"], Value::Bool(false));
    run(&f, &["rule", "toggle", "1"]).unwrap();
    let shown: Value = serde_json::from_str(&run(&f, &["rule", "show", "1", "--json"]).unwrap()).unwrap();
    assert_eq!(shown["enabled"], Value::Bool(true));

    // The daemon's own checks answer.
    let conflict = err(run(&f, &["rule", "add", "--set", "in_ip=0.0.0.0", "--set", "in_port=8080", "--set", "out_ip=192.0.2.11", "--set", "out_port=81"]));
    assert!(conflict.starts_with("POST /api/rules: create[1] in_port: listener conflicts with rule #1") && conflict.ends_with("(HTTP 400)"), "{conflict}");
    assert!(err(run(&f, &["rule", "update", "1", "--set", "bogus=1"])).starts_with("rule has no field \"bogus\" (fields: in_interface, in_ip"));
    assert_eq!(err(run(&f, &["rule", "update", "1", "--set", "in_port=http"])), "--set in_port: \"http\" is not a JSON value (true, false, a number)");
    assert_eq!(err(run(&f, &["rule", "update", "1"])), "nothing to change: give --set field=value or --file");
    assert_eq!(err(run(&f, &["rule", "show", "9"])), "rule 9 not found");
    assert_eq!(err(run(&f, &["rule", "show", "x"])), "invalid rule id \"x\"");
    assert_eq!(err(run(&f, &["rule", "list", "--set", "a=b"])), "flag --set does not apply here");
    assert_eq!(err(run(&f, &["rule", "frob"])), "unknown rule command \"frob\" (see veer rule help)");

    let validated = run(&f, &["rule", "validate", "--set", "in_ip=0.0.0.0", "--set", "in_port=9090", "--set", "out_ip=192.0.2.12", "--set", "out_port=90"]).unwrap();
    assert!(validated.contains("\"valid\": true"), "{validated}");
    // One that conflicts is told as the API does, and by the exit code.
    let (answer, failed) = printed_and_failed(&f.transport, &["rule", "validate", "--set", "in_ip=0.0.0.0", "--set", "in_port=8080", "--set", "out_ip=192.0.2.12", "--set", "out_port=90"]);
    assert_eq!(answer["valid"], false);
    assert!(failed.starts_with("not valid: create[1] in_port: listener conflicts with rule #1"), "{failed}");
    assert_eq!(run(&f, &["rule", "delete", "1"]).unwrap(), "deleted rule 1\n");
    assert_eq!(run(&f, &["rule", "list"]).unwrap().lines().count(), 1);
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn a_range_without_an_enabled_route_is_switched_by_toggle_only_when_needed() {
    let f = fixture();
    let added = run(
        &f,
        &["range", "add", "--data", r#"{"in_ip":"0.0.0.0","start_port":10000,"end_port":10010,"out_ip":"192.0.2.20","out_start_port":20000,"protocol":"tcp"}"#],
    )
    .unwrap();
    assert_eq!(added, "added range 1\n");
    let enabled = |f: &Fixture| -> bool { serde_json::from_str::<Value>(&run(f, &["range", "show", "1"]).unwrap()).unwrap()["enabled"].as_bool().unwrap() };
    assert!(enabled(&f));
    run(&f, &["range", "disable", "1"]).unwrap();
    run(&f, &["range", "disable", "1"]).unwrap();
    assert!(!enabled(&f));
    run(&f, &["range", "enable", "1"]).unwrap();
    assert!(enabled(&f));
    let list = run(&f, &["range"]).unwrap();
    assert!(list.contains("0.0.0.0:10000-10010") && list.contains("192.0.2.20:20000"), "{list}");
}

/// `enabled` of the only object of a kind.
fn enabled(f: &Fixture, noun: &str) -> bool {
    serde_json::from_str::<Value>(&run(f, &[noun, "show", "1"]).unwrap()).unwrap()["enabled"].as_bool().unwrap()
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn enabled_among_the_fields_is_never_ignored() {
    for (noun, add, other, port) in [
        ("rule", r#"{"in_ip":"0.0.0.0","in_port":8080,"out_ip":"192.0.2.10","out_port":80}"#, r#"{"in_ip":"0.0.0.0","in_port":9090,"out_ip":"192.0.2.10","out_port":80}"#, "in_port"),
        (
            "range",
            r#"{"in_ip":"0.0.0.0","start_port":10000,"end_port":10010,"out_ip":"192.0.2.20"}"#,
            r#"{"in_ip":"0.0.0.0","start_port":20000,"end_port":20010,"out_ip":"192.0.2.20"}"#,
            "start_port",
        ),
        ("site", r#"{"domain":"a.example","backend_ip":"192.0.2.10","backend_http_port":80}"#, r#"{"domain":"b.example","backend_ip":"192.0.2.10","backend_http_port":80}"#, ""),
    ] {
        if noun == "site" && !crate::edition::SITES {
            continue;
        }
        let f = fixture();
        // Added switched off would open the port until it is disabled.
        let refused = err(run(&f, &[noun, "add", "--data", add, "--set", "enabled=false"]));
        assert_eq!(refused, format!("a {noun} is always added enabled: leave \"enabled\" out, then run veer {noun} disable ID"));
        assert_eq!(err(run(&f, &[noun, "add", "--data", add, "--set", "enabled=1"])), "enabled is true or false");
        assert_eq!(run(&f, &[noun, "list"]).unwrap().lines().count(), 1, "{noun}");
        run(&f, &[noun, "add", "--data", add, "--set", "enabled=true"]).unwrap();
        run(&f, &[noun, "add", "--data", other]).unwrap();

        assert_eq!(run(&f, &[noun, "update", "1", "--set", "enabled=false"]).unwrap(), format!("updated {noun} 1\n"));
        assert!(!enabled(&f, noun), "{noun}");
        // Other fields leave the state alone, also with the state it has.
        run(&f, &[noun, "update", "1", "--set", "tag=x", "--set", "enabled=false"]).unwrap();
        run(&f, &[noun, "update", "1", "--set", "tag=y"]).unwrap();
        assert!(!enabled(&f, noun), "{noun}");
        let shown: Value = serde_json::from_str(&run(&f, &[noun, "update", "1", "--data", r#"{"id":7,"enabled":true,"tag":"z"}"#, "--json"]).unwrap()).unwrap();
        assert_eq!((shown["id"].as_i64(), shown["enabled"].as_bool(), shown["tag"].as_str()), (Some(1), Some(true), Some("z")), "{noun}");
        assert!(enabled(&f, noun), "{noun}");
        assert_eq!(err(run(&f, &[noun, "update", "1", "--data", r#"{"id":7}"#])), "nothing to change: give --set field=value or --file");

        // Half an update is told apart from a refused one.
        if !port.is_empty() {
            let taken = format!("{port}={}", if noun == "rule" { "9090" } else { "20000" });
            let end = if noun == "rule" { "tag=z" } else { "end_port=20010" };
            let half = err(run(&f, &[noun, "update", "1", "--set", "protocol=icmp", "--set", "enabled=false"]));
            assert!(half.starts_with(&format!("{noun} 1 is disabled now, but its other fields did not change: PUT ")), "{half}");
            assert!(!enabled(&f, noun), "{noun}");
            // Off, it may take the port of another one; it cannot be turned on there.
            let half = err(run(&f, &[noun, "update", "1", "--set", &taken, "--set", end, "--set", "enabled=true"]));
            assert!(half.starts_with(&format!("{noun} 1 is updated, but still disabled: POST ")), "{half}");
            assert!(!enabled(&f, noun), "{noun}");
        }
    }
    // The API takes the names in any case.
    let f = fixture();
    let add = r#"{"In_IP":"0.0.0.0","in_port":8080,"out_ip":"192.0.2.10","out_port":80,"Enabled":false}"#;
    assert!(err(run(&f, &["rule", "add", "--data", add])).starts_with("a rule is always added enabled"));
    assert_eq!(err(run(&f, &["rule", "add", "--data", r#"{"enabled":true,"ENABLED":false}"#])), "\"enabled\" is there twice");
    run(&f, &["rule", "add", "--data", add, "--set", "enabled=true"]).unwrap();
    run(&f, &["rule", "update", "1", "--data", r#"{"Enabled":false}"#]).unwrap();
    assert!(!enabled(&f, "rule"));
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn a_rule_batch_does_what_enabled_says() {
    let f = fixture();
    let batch = |command: &str, body: &str| run(&f, &["rule", command, "--data", body]);
    let rule = r#"{"in_ip":"0.0.0.0","in_port":8080,"out_ip":"192.0.2.10","out_port":80"#;
    for command in ["batch", "validate"] {
        let refused = err(batch(command, &format!(r#"{{"create":[{rule},"enabled":false}}]}}"#)));
        assert!(refused.starts_with("a rule is always added enabled"), "{refused}");
    }
    assert!(err(batch("validate", &format!(r#"{rule},"enabled":false}}"#))).starts_with("a rule is always added enabled"));
    batch("batch", &format!(r#"{{"Create":[{rule},"enabled":true}}]}}"#)).unwrap();
    assert!(enabled(&f, "rule"));

    let update = |more: &str| format!(r#"{{"update":[{{"id":1,"in_ip":"0.0.0.0","in_port":8080,"out_ip":"192.0.2.11","out_port":80{more}}}]"#);
    batch("validate", &format!("{}}}", update(r#","enabled":false"#))).unwrap();
    assert!(enabled(&f, "rule"));
    batch("batch", &format!("{}}}", update(r#","Enabled":false"#))).unwrap();
    assert!(!enabled(&f, "rule"));
    let shown: Value = serde_json::from_str(&run(&f, &["rule", "show", "1"]).unwrap()).unwrap();
    assert_eq!(shown["out_ip"], "192.0.2.11");
    // Without it the state stays; with the same in both places it is one switch.
    batch("batch", &format!("{}}}", update(""))).unwrap();
    assert!(!enabled(&f, "rule"));
    batch("batch", &format!(r#"{},"set_enabled":[{{"id":1,"enabled":true}}]}}"#, update(r#","enabled":true"#))).unwrap();
    assert!(enabled(&f, "rule"));

    let refused = err(batch("batch", &format!(r#"{},"set_enabled":[{{"id":1,"enabled":true}}]}}"#, update(r#","enabled":false"#))));
    assert_eq!(refused, "\"update\" and \"set_enabled\" disagree about rule 1");
    assert_eq!(err(batch("batch", &format!("{}}}", update(r#","enabled":1"#)))), "enabled is true or false");
    assert!(enabled(&f, "rule"));
}

#[test]
fn a_switch_that_would_do_nothing_is_refused() {
    let t = scripted(&[]);
    for words in [["rule", "add", "--disabled"], ["ipv6", "add", "--disabled"], ["rule", "list", "--disabled"]] {
        assert_eq!(err(run_on(&t, &words)), "flag --disabled does not apply here", "{words:?}");
    }
    let t = scripted(&[(200, "{}")]);
    run_on(&t, &["plugin", "record-set", "ddns", "profiles", "home", "--data", "{}", "--disabled"]).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&t.calls.lock().unwrap()[0].2).unwrap(), json!({"data": {}, "enabled": false}));
}

#[test]
fn an_ipv6_assignment_is_added_enabled_unless_told_otherwise() {
    for (extra, want) in [(None, true), (Some("enabled=true"), true), (Some("enabled=false"), false)] {
        let t = scripted(&[(200, r#"{"id":1}"#)]);
        let mut words = vec!["ipv6", "add", "--set", "parent_interface=eth0"];
        words.extend(extra.iter().flat_map(|set| ["--set", *set]));
        assert_eq!(run_on(&t, &words).unwrap(), "added ipv6 1\n");
        let body: Value = serde_json::from_str(&t.calls.lock().unwrap()[0].2).unwrap();
        assert_eq!(body, json!({"parent_interface": "eth0", "enabled": want}));
    }
    // Its update takes the state with the other fields.
    let t = scripted(&[(200, r#"[{"id":1,"parent_interface":"eth0","enabled":true}]"#), (200, r#"{"id":1}"#)]);
    run_on(&t, &["ipv6", "update", "1", "--set", "enabled=false"]).unwrap();
    let calls = t.calls.lock().unwrap().clone();
    assert_eq!((calls.len(), calls[1].0.as_str()), (2, "PUT"));
    assert_eq!(serde_json::from_str::<Value>(&calls[1].2).unwrap(), json!({"id": 1, "parent_interface": "eth0", "enabled": false}));
}

#[test]
fn help_never_runs_a_command() {
    // Without a daemon: a command that ran would fail to connect.
    let cli = |words: &[&str]| -> String {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let words = strings(words);
        if words[0] == "plugin" {
            let mut rest = words[2..].to_vec();
            rest.extend(strings(&["--socket", "/nowhere/api.sock"]));
            run_plugin_api_cli(&words[1], &rest, &mut out).unwrap();
        } else {
            let (handled, result) = run_api_cli(&words, &mut out, &mut err);
            assert!(handled);
            result.unwrap();
        }
        String::from_utf8(out).unwrap()
    };
    for sub in PLUGIN_API_COMMANDS.iter().chain(PLUGIN_INSTALL_COMMANDS) {
        for words in [vec!["plugin", *sub, "--help"], vec!["plugin", *sub, "upnp", "-h"], vec!["plugin", *sub, "help"]] {
            let text = cli(&words);
            assert!(text.starts_with("Usage:\n  veer plugin ") && text.contains(sub) && text.contains("--socket PATH"), "{words:?}: {text}");
        }
    }
    assert_eq!(cli(&["plugin", "disable", "upnp", "--help"]).lines().nth(1).unwrap().split("  ").nth(1), Some("veer plugin enable|disable ID"));
    assert!(cli(&["plugin", "install", "--help"]).contains("install or update from a .veerpkg"));
    assert!(!cli(&["plugin", "install", "--help"]).contains("uninstall"));
    for sub in TOKEN_KEY_COMMANDS {
        for word in ["help", "--help"] {
            let (mut out, mut note) = (Vec::new(), Vec::new());
            run_token_key_cli(sub, &strings(&[word, "--socket", "/nowhere/api.sock"]), &mut out, &mut note).unwrap();
            assert!(String::from_utf8(out).unwrap().starts_with("Usage:"), "token {sub} {word}");
        }
    }
    for noun in KINDS.iter().map(|kind| kind.noun) {
        for words in [vec![noun, "help"], vec![noun, "delete", "1", "--help"], vec![noun, "add", "-h"]] {
            assert!(cli(&words).starts_with(&format!("Usage:\n  veer {noun} [list]\n")), "{words:?}");
        }
    }
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn the_examples_of_the_usage_work() {
    for kind in KINDS {
        let usage = kind_usage(kind.noun);
        let mut object = Map::new();
        apply_sets(kind, &mut object, kind.example).unwrap();
        assert_eq!(object.len(), kind.example.len());
        let line = usage.lines().find(|line| line.starts_with(&format!("  veer {} add --set {}", kind.noun, kind.example[0]))).unwrap();
        // The others name interfaces, which this host does not have.
        if ["rule", "range"].contains(&kind.noun) || (kind.noun == "site" && crate::edition::SITES) {
            let words: Vec<&str> = line.split_whitespace().skip(1).collect();
            assert_eq!(run(&fixture(), &words).unwrap(), format!("added {} 1\n", kind.noun));
        }
    }
}

#[cfg_attr(not(feature = "userspace-forward"), ignore = "needs userspace forwarding")]
#[test]
fn api_calls_any_route_and_show_prints_views() {
    let f = fixture();
    assert_eq!(run(&f, &["api", "/api/rules"]).unwrap(), "[]\n");
    let created = run(&f, &["api", "post", "/api/rules", "-d", r#"{"in_ip":"0.0.0.0","in_port":8443,"out_ip":"192.0.2.30","out_port":443}"#]).unwrap();
    assert!(created.contains("\"in_port\": 8443"), "{created}");
    assert_eq!(err(run(&f, &["api", "DELETE", "/api/rules?id=77"])), "DELETE /api/rules?id=77: delete#77 id: rule not found (HTTP 404)");
    assert_eq!(err(run(&f, &["api", "rules"])), "the path must start with /, as in /api/rules");
    assert!(run(&f, &["show", "tags"]).unwrap().starts_with('['));
    assert!(run(&f, &["show", "stats", "rules"]).is_ok());
    assert_eq!(err(run(&f, &["show", "stats", "bogus"])), "no stats for \"bogus\"");
    assert_eq!(err(run(&f, &["show", "bogus"])), "unknown thing to show \"bogus\" (see veer show help)");
}

/// Answers scripted per request and records what was asked.
#[derive(Default)]
struct Scripted {
    calls: Mutex<Vec<(String, String, String)>>,
    answers: Mutex<Vec<(u16, &'static str)>>,
}

impl ApiTransport for Scripted {
    fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<ApiResponse> {
        self.calls.lock().unwrap().push((method.to_string(), path.to_string(), String::from_utf8_lossy(body.unwrap_or_default()).into_owned()));
        let (status, body) = self.answers.lock().unwrap().remove(0);
        Ok(ApiResponse { status, headers: Vec::new(), body: body.as_bytes().to_vec() })
    }
}

fn scripted(answers: &[(u16, &'static str)]) -> Scripted {
    Scripted { calls: Mutex::new(Vec::new()), answers: Mutex::new(answers.to_vec()) }
}

#[test]
fn show_stats_prints_every_page() {
    let t = scripted(&[
        (200, r#"{"page":1,"total":3,"items":[{"rule_id":1},{"rule_id":2}]}"#),
        (200, r#"{"page":2,"total":3,"items":[{"rule_id":3}]}"#),
    ]);
    let shown: Value = serde_json::from_str(&run_on(&t, &["show", "stats", "rules"]).unwrap()).unwrap();
    assert_eq!(shown["items"], json!([{"rule_id": 1}, {"rule_id": 2}, {"rule_id": 3}]));
    let paths: Vec<String> = t.calls.lock().unwrap().iter().map(|call| call.1.clone()).collect();
    assert_eq!(paths, ["/api/rules/stats?page_size=5000", "/api/rules/stats?page_size=5000&page=2"]);
    // An entry gone between two pages: the first page comes again. And a list
    // without pages.
    let t = scripted(&[(200, r#"{"page":1,"total":2,"items":[{"range_id":1}]}"#), (200, r#"{"page":1,"total":1,"items":[{"range_id":1}]}"#)]);
    let shown: Value = serde_json::from_str(&run_on(&t, &["show", "stats", "ranges"]).unwrap()).unwrap();
    assert_eq!(shown["items"], json!([{"range_id": 1}]));
    let t = scripted(&[(200, r#"[{"site_id":1}]"#)]);
    assert!(run_on(&t, &["show", "stats", "sites"]).is_ok() && t.calls.lock().unwrap()[0].1 == "/api/sites/stats");
}

#[test]
fn plugin_commands_call_the_plugin_routes() {
    let t = scripted(&[(200, r#"{"plugins":[{"id":"wan_core","name":"WAN Core","version":"1.8.1","enabled":true,"status":"active"},{"id":"firewall","name":"Firewall","version":"1.0.0","enabled":false,"status":"disabled"}]}"#)]);
    let list = run_on(&t, &["plugin", "list"]).unwrap();
    assert_eq!(list, "ID        VERSION  ON   STATUS    NAME      ERROR\nwan_core  1.8.1    on   active    WAN Core  \nfirewall  1.0.0    off  disabled  Firewall  \n");

    let t = scripted(&[(200, r#"{"status":"completed","result":{"rx":1}}"#)]);
    let result = run_on(&t, &["plugin", "action", "wan_core", "stats", "-d", r#"{"profile":"a"}"#]).unwrap();
    assert_eq!(result, "{\n  \"rx\": 1\n}\n");
    assert_eq!(t.calls.lock().unwrap()[0], ("POST".to_string(), "/api/plugins/wan_core/actions/stats".to_string(), r#"{"payload":{"profile":"a"}}"#.to_string()));

    // record-set updates, or creates on 404.
    let t = scripted(&[(404, r#"{"error":"record not found"}"#), (201, r#"{"key":"main"}"#)]);
    assert_eq!(run_on(&t, &["plugin", "record-set", "wan_core", "settings", "main", "-d", r#"{"a":1}"#]).unwrap(), "saved settings/main of plugin wan_core\n");
    let calls = t.calls.lock().unwrap().clone();
    assert_eq!(calls[0].0, "PUT");
    assert_eq!(calls[0].1, "/api/plugins/wan_core/resources/settings/main");
    assert_eq!(calls[1], ("POST".to_string(), "/api/plugins/wan_core/resources/settings".to_string(), r#"{"data":{"a":1},"key":"main"}"#.to_string()));

    let t = scripted(&[(200, r#"{"logs":[{"sequence":2,"level":"info","message":"second","created_at":"t2"},{"sequence":1,"level":"warn","message":"first","fields":{"k":"v"},"created_at":"t1"}]}"#)]);
    assert_eq!(run_on(&t, &["plugin", "logs", "wan_core", "--level", "info", "--limit", "2"]).unwrap(), "t1 warn  first {\"k\":\"v\"}\nt2 info  second\n");
    assert_eq!(t.calls.lock().unwrap()[0].1, "/api/plugins/wan_core/logs?level=info&limit=2");

    let t = scripted(&[(200, r#"{"enabled":false}"#)]);
    assert_eq!(run_on(&t, &["plugin", "disable", "firewall"]).unwrap(), "disabled plugin firewall\n");
    assert_eq!(t.calls.lock().unwrap()[0].2, r#"{"enabled":false}"#);
    assert_eq!(err(run_on(&scripted(&[]), &["plugin", "show", "../x"])), "invalid plugin id \"../x\"");
}

fn run_with_input(transport: &dyn ApiTransport, words: &[&str], input: &[u8]) -> (String, Result<()>) {
    let mut out = Vec::new();
    let result = CliArgs::parse(&strings(&words[2..])).and_then(|args| run_plugin_api_command_with(words[1], &args, transport, &mut &input[..], &mut out));
    (String::from_utf8(out).unwrap(), result)
}

/// Installing, updating, rolling back and removing a plugin through the
/// local chain as root: the review, the confirmation, the result.
#[test]
fn plugins_are_installed_updated_rolled_back_and_removed_from_the_cli() {
    use crate::plugin_package_trust::test_support::{build_plugin_package_for_test, PluginPackageTestSpec};
    let dir = TempDir::new();
    let cfg = Arc::new(crate::plugin_control_runtime::test_support::plugins_enabled_test_config(Config { plugins_dir: dir.join("plugins"), ..Default::default() }));
    let db = open_test_db();
    let auth = Arc::new(new_web_auth(Arc::clone(&cfg), Some(db.db.clone()), None, WebAuthOptions::default()));
    let t = InProcess { handler: build_api_handlers(cfg, Some(db.db.clone()), None, auth, None, None).local };
    let package = |version: &'static str| {
        let spec = PluginPackageTestSpec {
            permissions: vec!["plugin.register"],
            control: "exports.onReconcile = function () {};".into(),
            ..PluginPackageTestSpec::new("cli_managed", version)
        };
        let path = dir.join(&format!("cli_managed-{version}.tar.gz"));
        std::fs::write(&path, build_plugin_package_for_test(&spec)).unwrap();
        path
    };
    let v1 = package("1.0.0");
    // Anything but y: the review, and nothing changes.
    let (out, result) = run_with_input(&t, &["plugin", "install", &v1], b"n\n");
    assert_eq!(format!("{:#}", result.unwrap_err()), "not confirmed: nothing was changed (answer y, or pass --yes)");
    assert!(out.starts_with("plugin cli_managed 1.0.0 (new)\n") && out.contains("UNSIGNED") && out.contains("plugin.register"), "{out}");
    assert!(out.ends_with("Apply cli_managed 1.0.0? [y/N] "), "{out}");
    let (out, result) = run_with_input(&t, &["plugin", "install", &v1], b"");
    assert!(result.is_err() && out.ends_with("[y/N] \n"), "{out}");
    assert!(run_on(&t, &["plugin", "list"]).unwrap().lines().all(|line| !line.starts_with("cli_managed")));
    let (out, result) = run_with_input(&t, &["plugin", "install", &v1], b"y\n");
    result.unwrap();
    assert!(out.contains("? [y/N] install cli_managed 1.0.0\n"), "{out}");
    let out = run_on(&t, &["plugin", "install", &package("2.0.0"), "--yes"]).unwrap();
    assert!(out.starts_with("plugin cli_managed 1.0.0 -> 2.0.0\n") && out.contains("update cli_managed 2.0.0\n  watched for 10 minutes"), "{out}");
    let history: Value = serde_json::from_str(&run_on(&t, &["plugin", "history", "cli_managed", "--json"]).unwrap()).unwrap();
    let history_id = history[0]["id"].as_str().unwrap().to_string();
    assert!(run_on(&t, &["plugin", "history", "cli_managed"]).unwrap().contains(&history_id));
    let out = run_on(&t, &["plugin", "rollback", "cli_managed", &history_id, "-y"]).unwrap();
    assert!(out.contains("2.0.0 -> 1.0.0") && out.contains("verified copy from this host's history") && out.contains("rollback cli_managed 1.0.0\n"), "{out}");
    let (out, result) = run_with_input(&t, &["plugin", "uninstall", "cli_managed", "--purge-data"], b"yes\n");
    result.unwrap();
    assert!(out.starts_with("Uninstall plugin cli_managed and delete its data (records, files, secrets)? [y/N] ") && out.contains("uninstall cli_managed"), "{out}");
    assert_eq!(err(run_on(&t, &["plugin", "install", "-"])), "give the package as a file: standard input answers the confirmation");
    assert!(err(run_on(&t, &["plugin", "update", "cli_managed"])).contains("follows no repository"));
    assert!(run_on(&t, &["plugin", "repos"]).unwrap().starts_with("ID"));
}

/// A repository installation applies its stages together; the approvals
/// follow what the review showed.
#[test]
fn repository_installs_apply_their_stages_together() {
    let signed = r#"{"id":"s1","plugin_id":"demo","version":"1.2.0","signed":true,"trusted":false,"publisher_status":"unknown","signer_name":"Acme","signer_id":"k1","privilege_digest":"d1","privilege_additions":["net.http"],"permissions":["net.http"],"dependencies":[{"id":"dep","version":">=2.0.0"}]}"#;
    let tuf = r#"{"id":"s2","plugin_id":"dep","version":"2.0.0","existing_version":"1.0.0","signed":true,"trusted":true,"trust_source":"tuf","repository_id":"official","privilege_digest":"d2"}"#;
    let plan: &'static str = Box::leak(format!(r#"{{"stages":[{signed},{tuf}],"reused":[{{"plugin_id":"base","version":"1.0.0"}}]}}"#).into_boxed_str());
    let t = scripted(&[(200, plan), (200, r#"{"operation":"batch_apply","plugins":[{"plugin_id":"demo","version":"1.2.0","operation":"install"},{"plugin_id":"dep","version":"2.0.0","operation":"update"}]}"#)]);
    let out = run_on(&t, &["plugin", "install", "--repository", "official", "demo@1.2.0", "--yes", "--remember-publisher"]).unwrap();
    assert!(out.starts_with("already installed: base 1.0.0\nplugin demo 1.2.0 (new)\n"), "{out}");
    let row = |label: &str, value: &str| format!("  {label:<17}{value}\n");
    assert!(out.contains("Acme (k1), a publisher seen for the first time") && out.contains(&row("NEW permissions", "net.http")) && out.contains(&row("needs", "dep >=2.0.0")), "{out}");
    assert!(out.contains(&format!("plugin dep 1.0.0 -> 2.0.0\n{}", row("signature", "verified by repository official"))), "{out}");
    assert!(out.ends_with("install demo 1.2.0\nupdate dep 2.0.0\n"), "{out}");
    let calls = t.calls.lock().unwrap().clone();
    assert_eq!(calls[0], ("POST".into(), "/api/plugin-repositories/plan".into(), r#"{"plugin_id":"demo","repository_id":"official","version":"1.2.0"}"#.into()));
    assert_eq!(calls[1].1, "/api/plugin-packages/apply-batch");
    assert_eq!(
        calls[1].2,
        r#"{"stages":[{"approve_publisher":true,"approve_unsigned":false,"approved_privilege_digest":"d1","remember_publisher":true,"stage_id":"s1"},{"approve_publisher":false,"approve_unsigned":false,"approved_privilege_digest":"","remember_publisher":false,"stage_id":"s2"}]}"#
    );

    // update: the plugin's repository and the version it offers.
    let t = scripted(&[
        (200, r#"[{"plugin_id":"demo","current_version":"1.0.0","available_version":"1.2.0","repository_id":"official","status":"update_available","hold":false,"target":{"plugin_id":"demo","version":"1.2.0"}}]"#),
        (200, r#"{"stages":[]}"#),
    ]);
    assert_eq!(run_on(&t, &["plugin", "update", "demo"]).unwrap(), "nothing to install\n");
    assert_eq!(t.calls.lock().unwrap()[1].2, r#"{"plugin_id":"demo","repository_id":"official","version":"1.2.0"}"#);
    let t = scripted(&[(200, r#"[{"plugin_id":"demo","current_version":"1.0.0","status":"held","hold":true,"reason":"held by policy"}]"#)]);
    assert_eq!(run_on(&t, &["plugin", "update", "demo"]).unwrap(), "plugin demo: held (held by policy)\n");

    // repos add reads the root from a file.
    let dir = TempDir::new();
    let root = dir.join("root.json");
    std::fs::write(&root, br#"{"signed":{"_type":"root"}}"#).unwrap();
    let t = scripted(&[(201, r#"{"id":"official"}"#)]);
    let out = run_on(&t, &["plugin", "repos", "add", "official", "--metadata-url", "https://r.example/metadata/", "--targets-url", "https://r.example/targets/", "--root", &root]).unwrap();
    assert_eq!(out, "added repository official; veer plugin repos refresh official reads its plugins\n");
    assert_eq!(
        t.calls.lock().unwrap()[0].2,
        r#"{"channel":"stable","id":"official","metadata_url":"https://r.example/metadata/","name":"official","root":{"signed":{"_type":"root"}},"targets_url":"https://r.example/targets/"}"#
    );
    assert_eq!(err(run_on(&scripted(&[]), &["plugin", "repos", "add", "official"])), "--metadata-url is required");

    // reload: the changes in the plugins directory, all or some.
    let t = scripted(&[(200, r#"{"hot_reload":{"updates":[]}}"#), (200, r#"{"hot_reload":{"updates":[{"plugin_id":"b"}]}}"#)]);
    assert_eq!(run_on(&t, &["plugin", "reload"]).unwrap(), "applied the changes in the plugins directory\n");
    assert_eq!(run_on(&t, &["plugin", "reload", "a"]).unwrap(), "applied the changes of a\nstill waiting: b\n");
    let calls = t.calls.lock().unwrap().clone();
    assert_eq!((calls[0].1.as_str(), calls[0].2.as_str()), ("/api/plugins/reload", ""));
    assert_eq!(calls[1].2, r#"{"plugin_ids":["a"]}"#);
    assert_eq!(err(run_on(&scripted(&[]), &["plugin", "uninstall", "x", "--channel", "a"])), "flag --channel does not apply here");
}

#[test]
fn flows_evict_sends_the_selectors() {
    let t = scripted(&[(200, r#"{"flows":3}"#)]);
    assert_eq!(run_on(&t, &["flows", "evict", "--client-ip", "192.168.1.0/24", "--egress-id", "2"]).unwrap(), "evicted 3 flows\n");
    assert_eq!(t.calls.lock().unwrap()[0].2, r#"{"client_ip":"192.168.1.0/24","egress_id":2}"#);
    assert!(err(run_on(&scripted(&[]), &["flows", "evict"])).starts_with("say which flows to evict"));
    assert_eq!(err(run_on(&scripted(&[]), &["flows", "evict", "--rule-id", "x"])), "--rule-id wants a number");
}

#[test]
fn drops_waits_for_the_watch_and_lists_it() {
    let finished = r#"{"state":"finished","seconds":1,"elapsed_seconds":1.0,"packets":9,"other_namespaces":4,"not_recorded":0,"entries_left_out":0,
        "cards":[{"interface":"wan0","rx_missed":15,"rx_errors":0,"tx_errors":0}],
        "entries":[
            {"packets":8,"reason":"NO_SOCKET","reason_code":3,"function":"tcp_v4_rcv","interface":"wan0","ifindex":2,"protocol":"IPv4","transport":"TCP",
             "example":{"length":60,"source":"192.0.2.1","source_port":40000,"destination":"198.51.100.7","destination_port":23}},
            {"packets":1,"reason":"","reason_code":65537,"function":"","interface":"","ifindex":7,"protocol":"IPv6","transport":"UDP",
             "example":{"length":90,"source":"2001:db8::1","source_port":1,"destination":"2001:db8::2","destination_port":2}}]}"#;
    let t = scripted(&[(200, r#"{"state":"running","seconds":1,"elapsed_seconds":1.0}"#), (200, finished)]);
    assert_eq!(
        run_on(&t, &["drops", "--seconds", "1"]).unwrap(),
        "\
PACKETS  REASON     FUNCTION    INTERFACE  PROTOCOL  FIRST PACKET
8        NO_SOCKET  tcp_v4_rcv  wan0       IPv4 TCP  192.0.2.1:40000 > 198.51.100.7:23
1        #65537     -           #7         IPv6 UDP  [2001:db8::1]:1 > [2001:db8::2]:2
wan0: the card counted 15 missed, 0 receive errors, 0 send errors
4 packets dropped in other network namespaces (containers)
"
    );
    let calls = t.calls.lock().unwrap();
    assert_eq!((calls[0].0.as_str(), calls[0].1.as_str(), calls[0].2.as_str()), ("POST", "/api/diagnostics/drops", r#"{"seconds":1}"#));
    assert_eq!((calls[1].0.as_str(), calls[1].1.as_str()), ("GET", "/api/diagnostics/drops"));
    drop(calls);
    let quiet = scripted(&[(200, r#"{"state":"finished","elapsed_seconds":10.0,"entries":[]}"#)]);
    assert_eq!(run_on(&quiet, &["drops"]).unwrap(), "no packets dropped in 10.0 s\n");
    let failed = [(200, r#"{"state":"finished","error":"no map"}"#)];
    assert_eq!(err(run_on(&scripted(&failed), &["drops"])), "no map");
    let (view, error) = printed_and_failed(&scripted(&failed), &["drops", "--json"]);
    assert_eq!((view["state"].as_str(), error.as_str()), (Some("finished"), "no map"));
    assert_eq!(err(run_on(&scripted(&[]), &["drops", "--seconds", "0"])), "--seconds wants a number above 0");
}

#[test]
fn http_responses_are_parsed() {
    let r = parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Veer-Read-Only: 1\r\nContent-Length: 2\r\n\r\n[]extra").unwrap();
    assert_eq!((r.status, r.body.as_slice(), r.header("x-veer-read-only")), (200, b"[]".as_slice(), Some("1")));
    let r = parse_http_response(b"HTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nnot \r\n5\r\nfound\r\n0\r\n\r\n").unwrap();
    assert_eq!((r.status, r.body.as_slice()), (404, b"not found".as_slice()));
    assert!(parse_http_response(b"HTTP/1.1 200 OK\r\n").is_err());
    assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_err());
}

#[test]
fn durations_take_units() {
    assert_eq!(parse_cli_duration("90s").unwrap(), 90);
    assert_eq!(parse_cli_duration("30m").unwrap(), 1800);
    assert_eq!(parse_cli_duration("1h30m").unwrap(), 5400);
    assert_eq!(parse_cli_duration("2d").unwrap(), 172800);
    for bad in ["", "30", "m", "0m", "5x", "1.5h"] {
        assert!(parse_cli_duration(bad).is_err(), "{bad}");
    }
}

#[test]
fn readonly_writes_the_file_and_status_reads_it() {
    #[cfg(target_os = "linux")]
    if !rustix::process::geteuid().is_root() {
        eprintln!("needs root");
        return;
    }
    let dir = TempDir::new();
    let path = dir.0.join(READ_ONLY_FILE_NAME).to_string_lossy().into_owned();
    let now = 1_800_000_000;
    let readonly = |words: &[&str], daemon: Option<&dyn ApiTransport>| -> Result<String> {
        let mut out = Vec::new();
        run_readonly(&CliArgs::parse(&strings(words))?, &path, now, daemon, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    };
    assert_eq!(readonly(&[], None).unwrap(), "read-only mode: off\n");
    assert!(readonly(&["on"], None).unwrap().starts_with("read-only mode on"));
    let record = read_read_only_file(&path).unwrap().unwrap();
    assert!(record.enabled && record.paused_until == 0 && record.changed_at == now && !record.changed_by.is_empty(), "{record:?}");
    let status = readonly(&["status"], None).unwrap();
    assert!(status.starts_with("read-only mode: on\nchanged "), "{status}");
    // The daemon has not reread the file yet.
    let daemon = Scripted { answers: Mutex::new(vec![(200, "{}")]), ..Default::default() };
    struct Flag(Scripted);
    impl ApiTransport for Flag {
        fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<ApiResponse> {
            let mut response = self.0.call(method, path, body)?;
            response.headers.push((READ_ONLY_HEADER.to_string(), "0".to_string()));
            Ok(response)
        }
    }
    let status = readonly(&[], Some(&Flag(daemon))).unwrap();
    assert!(status.ends_with("the daemon still has it off; it rereads the file within a second\n"), "{status}");
    let old_daemon = scripted(&[(200, "{}")]);
    assert!(readonly(&[], Some(&old_daemon)).unwrap().ends_with("the running daemon does not know read-only mode (an older version)\n"));

    assert!(readonly(&["off", "--for", "30m"], None).unwrap().starts_with("read-only mode paused: changes are allowed until "));
    let record = read_read_only_file(&path).unwrap().unwrap();
    assert!(record.enabled && record.paused_until == now + 1800, "{record:?}");
    assert!(readonly(&[], None).unwrap().starts_with("read-only mode: paused until "));
    assert_eq!(format!("{:#}", readonly(&["off", "--for", "8d"], None).unwrap_err()), "--for is at most 7d");
    assert_eq!(format!("{:#}", readonly(&["on", "--for", "1h"], None).unwrap_err()), "--for goes with veer readonly off");
    assert!(readonly(&["off"], None).unwrap().starts_with("read-only mode off"));
    assert!(!read_read_only_file(&path).unwrap().unwrap().enabled);
    let json_status: Value = serde_json::from_str(&readonly(&["--json"], None).unwrap()).unwrap();
    assert_eq!((json_status["active"].as_bool(), json_status["state"].as_str()), (Some(false), Some("off")));
    assert_eq!(format!("{:#}", readonly(&["frob"], None).unwrap_err()), "unknown readonly command \"frob\" (status, on or off)");
}

/// The socket itself: mode 0600, a stale socket replaced, another file
/// left alone, and a request served end to end.
#[cfg(target_os = "linux")]
#[test]
fn the_local_socket_serves_the_cli() {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    let f_dir = TempDir::new();
    let path = local_api_socket_path(&f_dir.0.to_string_lossy());
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let _enter = runtime.enter();
    std::fs::write(&path, b"not a socket").unwrap();
    // The fixture keeps the database open.
    let fx = fixture();
    let handler = Arc::clone(&fx.transport.handler);
    let refused = crate::api_local::start_local_api(&path, Arc::clone(&handler), crate::api_local::local_api_server_params());
    assert_eq!(format!("{:#}", refused.err().unwrap()), format!("{path} exists and is not a socket"));
    std::fs::remove_file(&path).unwrap();
    let stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
    drop(stale);
    let server = crate::api_local::start_local_api(&path, handler, crate::api_local::local_api_server_params()).unwrap();
    let meta = std::fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    let transport = UnixSocketTransport { path: path.clone() };
    let response = transport.call("GET", "/api/rules", None).unwrap();
    assert_eq!((response.status, String::from_utf8_lossy(&response.body).trim()), (200, "[]"));
    assert_eq!(response.header(READ_ONLY_HEADER), Some("0"));
    let interfaces = ["--set", "in_interface=lo", "--set", "out_interface=lo"];
    let added = run_on(&transport, &[&["rule", "add"], &interfaces[..], &["--set", "in_ip=0.0.0.0", "--set", "in_port=8080", "--set", "out_ip=192.0.2.10", "--set", "out_port=80"]].concat()).unwrap();
    assert_eq!(added, "added rule 1\n");
    runtime.block_on(server.shutdown(std::time::Duration::from_secs(5))).unwrap();
    assert!(transport.call("GET", "/api/rules", None).is_err());
}

/// The daemon's API server: TCP gated by read-only mode, the socket not,
/// and shutdown closing both.
#[cfg(target_os = "linux")]
#[test]
#[cfg_attr(not(feature = "net-api"), ignore = "this build has no network API (edition::NET_API)")]
fn the_daemon_serves_tcp_and_the_socket_and_read_only_mode_splits_them() {
    let dir = TempDir::new();
    let base = dir.0.to_string_lossy().into_owned();
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let _enter = runtime.enter();
    let db = open_test_db();
    // Port 0 means the default 8080: take a free one.
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port() as i64;
    let cfg = Arc::new(Config { web_bind: "127.0.0.1".into(), web_port: port, api_key: "e2e-token-0123456789abcdef".into(), ..Default::default() });
    let host = crate::host_settings::ApiHost { base_dir: base.clone(), config_path: "config.json".into(), ..Default::default() };
    let server = crate::api::start_api(cfg, Some(db.db.clone()), Some(Arc::new(ProcessManager::bare())), host).unwrap();
    assert!(server.serves_local());
    let addr = server.local_addr();
    let tcp = |method: &str, path: &str, body: &str| -> ApiResponse {
        use std::io::{Read, Write};
        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        let request = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer e2e-token-0123456789abcdef\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        stream.write_all(request.as_bytes()).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        parse_http_response(&raw).unwrap()
    };
    let socket = UnixSocketTransport { path: local_api_socket_path(&base) };
    let rule = r#"{"in_interface":"lo","out_interface":"lo","in_ip":"0.0.0.0","in_port":8080,"out_ip":"192.0.2.10","out_port":80}"#;
    let response = tcp("GET", "/api/rules", "");
    assert_eq!((response.status, response.header(READ_ONLY_HEADER)), (200, Some("0")));

    write_read_only_file(&veer_gocompat::filepath::join(&[&base, READ_ONLY_FILE_NAME]), &ReadOnlyRecord { enabled: true, ..Default::default() }).unwrap();
    // The daemon rereads the file within a second; reads tell when.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while tcp("GET", "/api/rules", "").header(READ_ONLY_HEADER) != Some("1") {
        assert!(std::time::Instant::now() < deadline, "the daemon never saw read-only mode");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let refused = tcp("POST", "/api/rules", rule);
    assert_eq!(refused.status, 423, "{}", String::from_utf8_lossy(&refused.body));
    assert_eq!(refused.header(READ_ONLY_HEADER), Some("1"));
    assert_eq!(tcp("GET", "/api/rules", "").status, 200);
    let added = run_on(&socket, &["rule", "add", "--data", rule]).unwrap();
    assert_eq!(added, "added rule 1\n");
    let mut out = Vec::new();
    run_readonly(&CliArgs::parse(&[]).unwrap(), &veer_gocompat::filepath::join(&[&base, READ_ONLY_FILE_NAME]), veer_gocompat::time::GoTime::now().unix_sec(), Some(&socket), &mut out).unwrap();
    assert_eq!(String::from_utf8(out).unwrap().lines().next(), Some("read-only mode: on"));

    runtime.block_on(server.shutdown(std::time::Duration::from_secs(5))).unwrap();
    assert!(std::net::TcpStream::connect(addr).is_err());
    assert!(socket.call("GET", "/api/rules", None).is_err());
}
