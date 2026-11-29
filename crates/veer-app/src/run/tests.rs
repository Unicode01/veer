//! TestVeerMainHelper and
//! TestVeerMainRejectsUnknownCommandsAndReportsCleanErrors
//! (cli_main_test.go), which run `Main` in a child process: the lib test
//! binary itself in helper mode (`veer_main_helper`), like Go's test
//! binary. Plus the Go flag details of the daemon flags.

use std::process::Command;

use super::*;
use crate::db::test_support::TempDir;

/// What the helper's stdout starts with: libtest's header (the helper
/// exits before libtest prints anything else).
pub(crate) const LIBTEST_HEADER: &str = "\nrunning 1 test\n";

/// TestVeerMainHelper: runs `Main` with the arguments of
/// `VEER_TEST_MAIN_ARGS` (split at white space, Go's strings.Fields) or
/// `VEER_TEST_MAIN_ARGV` (a JSON array), the build nonce of
/// `VEER_TEST_MAIN_NONCE`, then exits 0. Nothing without them (Go's
/// t.Skip).
#[test]
fn veer_main_helper() {
    let mut args = vec!["veer".to_string()];
    if let Ok(raw) = std::env::var("VEER_TEST_MAIN_ARGS") {
        args.extend(raw.split_whitespace().map(str::to_string));
    } else if let Ok(raw) = std::env::var("VEER_TEST_MAIN_ARGV") {
        let mut argv: Vec<String> = Vec::new();
        veer_gocompat::json::unmarshal(raw.as_bytes(), &mut argv).expect("VEER_TEST_MAIN_ARGV");
        args.extend(argv);
    } else {
        return;
    }
    let stamp = BuildStamp {
        nonce: std::env::var("VEER_TEST_MAIN_NONCE").unwrap_or_default(),
        toolchain: "rust-test".to_string(),
        ..Default::default()
    };
    veer_main(args, &stamp);
    let _ = std::io::stdout().flush();
    std::process::exit(0);
}

/// Runs `Main` in a child process in `dir` with `env`: (exit code,
/// stdout without libtest's header, stderr).
pub(crate) fn run_main_helper(dir: &std::path::Path, env: &[(&str, String)]) -> (i32, String, String) {
    let exe = std::env::current_exe().expect("test binary");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "run::tests::veer_main_helper", "--nocapture", "--test-threads=1"]).current_dir(dir);
    for name in ["VEER_TEST_MAIN_ARGS", "VEER_TEST_MAIN_ARGV", "VEER_TEST_MAIN_NONCE"] {
        cmd.env_remove(name);
    }
    for (name, value) in env {
        cmd.env(name, value);
    }
    let out = cmd.output().expect("run the helper");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stdout = stdout.strip_prefix(LIBTEST_HEADER).map(str::to_string).unwrap_or(stdout);
    // With one test thread libtest names the test before running it.
    let stdout = stdout.strip_prefix("test run::tests::veer_main_helper ... ").map(str::to_string).unwrap_or(stdout);
    (out.status.code().unwrap_or(-1), stdout, String::from_utf8_lossy(&out.stderr).into_owned())
}

// TestVeerMainRejectsUnknownCommandsAndReportsCleanErrors.
#[test]
fn veer_main_rejects_unknown_commands_and_reports_clean_errors() {
    let run = |args: &str| {
        let dir = TempDir::new();
        run_main_helper(&dir.0, &[("VEER_TEST_MAIN_ARGS", args.to_string())])
    };
    let (code, _, stderr) = run("kfunc status");
    assert!(code == 2 && stderr.contains(r#"unknown command "kfunc""#) && stderr.contains("veer kfuncs <command>"), "typo must not start the daemon: code={code} stderr={stderr}");
    let (code, stdout, _) = run("help");
    assert!(code == 0 && stdout.contains("veer kfuncs <command>"), "help: code={code} stdout={stdout}");
    let (code, _, stderr) = run("kfuncs bogus");
    assert!(code == 1 && stderr.contains(r#"veer kfuncs: unknown kfuncs subcommand "bogus""#), "subcommand error: code={code} stderr={stderr}");
    assert!(!stderr.contains("kfuncs command:"), "errors must not use the log prefix: {stderr}");
}

#[test]
fn daemon_flags_parse_like_go_flag_command_line() {
    let parse = |items: &[&str]| {
        let mut flags = veer_daemon_flags("veer");
        let mut out = Vec::new();
        let result = flags.parse(&items.iter().map(|s| s.to_string()).collect::<Vec<_>>(), &mut out);
        (flags, result, String::from_utf8(out).unwrap())
    };
    // The spellings procmgr_workers.rs and the service use.
    for items in [
        &["--worker", "--id", "3", "--sock", "/run/x.sock"][..],
        &["-worker", "-id=3", "-sock=/run/x.sock"],
        &["-worker=true", "--id=0x3", "--sock", "/run/x.sock"],
        &["--worker=1", "-id", "0b11", "-sock", "/run/x.sock"],
    ] {
        let (flags, result, out) = parse(items);
        assert!(result.is_ok() && out.is_empty(), "{items:?}: {result:?} {out}");
        assert!(flags.get_bool("worker") && flags.get_string("sock") == "/run/x.sock", "{items:?}");
        assert_eq!(flags.value::<IntValue>("id").map(|v| v.0), Some(3), "{items:?}");
        assert_eq!(flags.get_string("config"), "config.json");
    }
    let (flags, result, _) = parse(&["--worker", "true"]);
    assert!(result.is_ok() && flags.get_bool("worker") && flags.args() == ["true"], "a separate true is a positional argument");
    let (_, result, out) = parse(&["-id=abc"]);
    assert_eq!(result.unwrap_err().to_string(), "invalid value \"abc\" for flag -id: parse error");
    assert_eq!(out, format!("invalid value \"abc\" for flag -id: parse error\n{}", crate::cli_main::VEER_USAGE));
    let (_, result, _) = parse(&["-id", "9223372036854775808"]);
    assert_eq!(result.unwrap_err().to_string(), "invalid value \"9223372036854775808\" for flag -id: value out of range");
    let (_, result, out) = parse(&["-h"]);
    assert!(result.unwrap_err().is_help() && out == crate::cli_main::VEER_USAGE, "-h prints the veer usage");
}

#[test]
fn parse_int_base0_follows_go_strconv() {
    use IntError::{Range, Syntax};
    for (s, want) in [
        ("0", Ok(0)),
        ("-0", Ok(0)),
        ("17", Ok(17)),
        ("+17", Ok(17)),
        ("-17", Ok(-17)),
        ("017", Ok(15)),
        ("0o17", Ok(15)),
        ("0O17", Ok(15)),
        ("0x1f", Ok(31)),
        ("0X1F", Ok(31)),
        ("0b101", Ok(5)),
        ("1_000", Ok(1000)),
        ("0x_1f", Ok(31)),
        ("1__0", Err(Syntax)),
        ("_1", Err(Syntax)),
        ("1_", Err(Syntax)),
        ("08", Err(Syntax)),
        ("0x", Err(Syntax)),
        ("0b", Err(Syntax)),
        ("0b2", Err(Syntax)),
        ("", Err(Syntax)),
        ("-", Err(Syntax)),
        ("+", Err(Syntax)),
        ("1.5", Err(Syntax)),
        (" 1", Err(Syntax)),
        ("abc", Err(Syntax)),
        ("9223372036854775807", Ok(i64::MAX)),
        ("-9223372036854775808", Ok(i64::MIN)),
        ("9223372036854775808", Err(Range(i64::MAX))),
        ("-9223372036854775809", Err(Range(i64::MIN))),
        ("0x8000000000000000", Err(Range(i64::MAX))),
        ("18446744073709551616", Err(Range(i64::MAX))),
        // Go stops at the overflow: what follows is not looked at.
        ("99999999999999999999x", Err(Range(i64::MAX))),
        ("-99999999999999999999x", Err(Range(i64::MIN))),
    ] {
        assert_eq!(parse_int_base0(s), want, "{s:?}");
    }
}

#[test]
fn compute_binary_hash_is_the_sha256_of_the_executable() {
    // The test binary is hundreds of MB (slow to hash in a debug build), so
    // the hash half runs on a small file; the workers re-export the same
    // function (worker::pending), and the procmgr live tests hash the real
    // binary on both sides of a hot restart.
    let dir = TempDir::new();
    let file = dir.join("veer");
    std::fs::write(&file, b"veer binary").unwrap();
    assert_eq!(binary_file_hash(&file), "3378948fafe3be04963e2960bec50d59b9f390fd96ae76bfbf9f12f26b01f0a8");
    assert_eq!(binary_file_hash(&dir.join("missing")), "", "an unreadable executable hashes to nothing");
}

#[test]
fn log_startup_phase_prints_go_durations() {
    let total = GoTime::now().add(-veer_gocompat::time::GoDuration::from_millis(1500));
    let phase = GoTime::now().add(-veer_gocompat::time::GoDuration::from_millis(20));
    let msg = startup_phase_message("init db", &phase, &total);
    assert!(msg.starts_with("startup: init db completed in 2") && msg.contains("ms (total=1.5") && msg.ends_with("s)"), "{msg}");
    let now = GoTime::now();
    assert_eq!(startup_phase_message("x", &now, &now), "startup: x completed in 0s (total=0s)");
}
