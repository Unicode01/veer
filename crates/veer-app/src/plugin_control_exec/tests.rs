//! Ports of plugin_control_exec_test.go and
//! plugin_control_exec_linux_test.go. Go re-ran its test binary as the
//! helper command; libtest prints its own header on stdout, so the helper
//! here is `/bin/sh` (and `cmd.exe` on Windows).

use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_gocompat::json::GoValue;

use super::*;
use crate::model::{LoadedPlugin, PluginControl};

#[cfg(unix)]
fn sh(script: &str, args: &[&str]) -> PluginExecRequest {
    let mut all = vec!["-c".to_string(), script.to_string(), "exec-test".to_string()];
    all.extend(args.iter().map(|arg| arg.to_string()));
    PluginExecRequest { command: "/bin/sh".into(), args: all.into(), ..Default::default() }
}

/// The Go helper's `echo` mode: the first argument, the secret variable,
/// stdin, "test stderr" on stderr, exit 7.
#[cfg(unix)]
const ECHO: &str = r#"printf 'A:%s\n' "$1"; printf 'S:%s\n' "${VEER_EXEC_TEST_SECRET-unset}"; cat; printf 'test stderr' >&2; exit 7"#;

/// Go TestPluginExecPassesLiteralArgumentsAndStdin.
#[cfg(unix)]
#[test]
fn passes_literal_arguments_and_stdin() {
    std::env::set_var("VEER_EXEC_TEST_SECRET", "must-not-be-inherited");
    let argument = "$(echo unsafe); spaces & quotes'";
    let mut request = sh(ECHO, &[argument]);
    request.stdin = "private key\n".into();
    let (result, err) = run_plugin_exec(&request, Duration::from_secs(5), &|| false);
    assert!(err.is_none(), "exec error = {err:?}");
    assert!(result.exit_code == 7 && result.stderr == "test stderr" && !result.timed_out && !result.truncated, "exec = {result:?}");
    assert_eq!(result.stdout, format!("A:{argument}\nS:unset\nprivate key\n"));
}

/// Go TestPluginExecTimeoutStopAndOutputLimit.
#[cfg(unix)]
#[test]
fn timeout_stop_and_output_limit() {
    for mode in ["timeout", "stop", "output"] {
        let request = if mode == "output" { sh("while :; do printf xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done", &[]) } else { sh("sleep 60", &[]) };
        let timeout = if mode == "timeout" { Duration::from_millis(100) } else { Duration::from_secs(5) };
        let start = Instant::now();
        let stopped = move || mode == "stop" && start.elapsed() >= Duration::from_millis(100);
        let (result, err) = run_plugin_exec(&request, timeout, &stopped);
        let took = start.elapsed();
        assert!(err.is_none() && took <= Duration::from_secs(4), "{mode}: result = {result:?}, error = {err:?}, took {took:?}");
        let output = result.stdout.len() + result.stderr.len();
        let ok = match mode {
            "timeout" => result.timed_out && !result.cancelled,
            "stop" => result.cancelled && !result.timed_out,
            _ => result.truncated && !result.cancelled && output <= PLUGIN_EXEC_MAX_OUTPUT_BYTES,
        };
        assert!(ok, "{mode}: wrong termination state {result:?} (output {output})");
        assert_eq!(result.exit_code, -1, "{mode}: a killed command has no exit code");
    }
}

/// Go TestPluginExecCleansChildProcessGroup.
#[cfg(target_os = "linux")]
#[test]
fn cleans_child_process_group() {
    for wait in [false, true] {
        let dir = crate::db::test_support::TempDir::new();
        let marker = dir.join("leaked-child");
        let mut script = r#"(sleep 0.6; echo leaked > "$1") &"#.to_string();
        if wait {
            script.push_str(" wait");
        }
        let (result, err) = run_plugin_exec(&sh(&script, &[&marker]), Duration::from_millis(150), &|| false);
        assert!(err.is_none(), "exec error = {err:?}");
        if wait {
            assert!(result.timed_out, "expected timeout: {result:?}");
        } else {
            assert!(result.truncated || result.timed_out, "closing inherited output pipes must report incomplete output: {result:?}");
        }
        std::thread::sleep(Duration::from_millis(700));
        assert!(std::fs::metadata(&marker).is_err(), "child survived command cleanup (wait = {wait})");
    }
}

/// A command that does not exist fails as Go's start error.
#[cfg(unix)]
#[test]
fn start_error_follows_go() {
    let request = PluginExecRequest { command: "/nonexistent/veer-exec".into(), ..Default::default() };
    let (result, err) = run_plugin_exec(&request, Duration::from_secs(1), &|| false);
    assert_eq!(result.exit_code, -1);
    assert_eq!(format!("{:#}", err.unwrap()), "execute command: fork/exec /nonexistent/veer-exec: no such file or directory");
    let (_, err) = run_plugin_exec(&request, Duration::from_secs(1), &|| true);
    assert_eq!(format!("{:#}", err.unwrap()), "plugin execution stopped");
}

/// The Windows helper: cmd.exe's exit code and stderr.
#[cfg(windows)]
#[test]
fn windows_exit_code_and_stderr() {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let request = PluginExecRequest {
        command: format!("{root}\\System32\\cmd.exe"),
        args: vec!["/c".to_string(), "echo out& echo test stderr 1>&2& exit 7".to_string()].into(),
        ..Default::default()
    };
    let (result, err) = run_plugin_exec(&request, Duration::from_secs(5), &|| false);
    assert!(err.is_none(), "exec error = {err:?}");
    assert!(result.exit_code == 7 && result.stdout.trim() == "out" && result.stderr.trim() == "test stderr", "exec = {result:?}");
}

fn exec_host(permissions: &[&str]) -> Arc<PluginControlHost> {
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "exec_probe".into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl { permissions: permissions.iter().map(|p| p.to_string()).collect::<Vec<_>>().into(), ..Default::default() }));
    let host = PluginControlHost::new_unbound(plugin);
    host.set_cfg(Some(Arc::new(Config::default())));
    host.install().unwrap();
    host
}

/// Go TestPluginExecBrokerAuthorization.
#[test]
fn broker_authorization() {
    #[cfg(unix)]
    let argument = GoValue::Object([("command".to_string(), GoValue::String("/bin/sh".into())), ("args".to_string(), GoValue::Array(vec![GoValue::String("-c".into()), GoValue::String("exit 7".into())]))].into_iter().collect());
    #[cfg(windows)]
    let argument = GoValue::Object(
        [
            ("command".to_string(), GoValue::String(format!("{}\\System32\\cmd.exe", std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into())))),
            ("args".to_string(), GoValue::Array(vec![GoValue::String("/c".into()), GoValue::String("exit 7".into())])),
        ]
        .into_iter()
        .collect(),
    );
    for mode in ["local", "remote", "permission", "registration", "upgrade", "migration", "deadline"] {
        let host = exec_host(if mode == "permission" { &[] } else { &["exec"] });
        match mode {
            "remote" => host.set_cfg(Some(Arc::new(Config { plugins_remote_install_enabled: true, ..Default::default() }))),
            "registration" => host.state.lock().registration_phase = true,
            "upgrade" => host.state.lock().upgrade_phase = true,
            "migration" => host.state.lock().migration_phase = true,
            "deadline" => host.state.lock().execution_deadline = Some(Instant::now() - Duration::from_secs(1)),
            _ => {}
        }
        let result = host.call_plugin_host_method("process.exec", vec![argument.clone()]);
        if mode == "local" {
            let (value, _) = result.unwrap_or_else(|err| panic!("local broker error = {err:#}"));
            let text = String::from_utf8(veer_gocompat::json::marshal(&value).unwrap()).unwrap();
            assert!(text.contains(r#""exit_code":7"#), "local broker result = {text}");
        } else {
            assert!(result.is_err(), "{mode} broker unexpectedly executed: {result:?}");
        }
    }
}

/// Go TestPluginExecValidatesRequest.
#[test]
fn validates_request() {
    let valid = PluginExecRequest { command: if cfg!(windows) { "C:\\Windows\\System32\\cmd.exe".into() } else { "/bin/sh".into() }, ..Default::default() };
    assert!(validate_plugin_exec_request(&valid).is_ok());
    let mutations: Vec<Box<dyn Fn(&mut PluginExecRequest)>> = vec![
        Box::new(|r| r.command = "relative".into()),
        Box::new(|r| r.command.push('\0')),
        Box::new(|r| r.args = vec!["\0".to_string()].into()),
        Box::new(|r| r.timeout_ms = -1),
        Box::new(|r| r.timeout_ms = 1 << 62),
        Box::new(|r| r.args = vec![String::new(); 129].into()),
        Box::new(|r| r.stdin = "x".repeat(PLUGIN_EXEC_MAX_INPUT_BYTES + 1)),
    ];
    for mutate in mutations {
        let mut request = valid.clone();
        mutate(&mut request);
        assert!(validate_plugin_exec_request(&request).is_err(), "invalid request accepted: {request:?}");
    }
    let mut request = valid.clone();
    request.timeout_ms = 15000;
    assert_eq!(validate_plugin_exec_request(&request).unwrap(), Duration::from_secs(15));
    request.timeout_ms = 15001;
    assert_eq!(format!("{:#}", validate_plugin_exec_request(&request).unwrap_err()), "timeout_ms must be between 1 and 15000");
}

/// Go TestPluginExecThroughIsolatedAndInProcessRuntime (the in-process
/// runtime; isolated plugins run native workers here) and the audit row.
#[cfg(unix)]
#[test]
fn exec_through_runtime() {
    use crate::db::test_support::{open_test_db, TempDir};
    use crate::plugin_control_runtime::test_support::*;
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "exec_runtime",
        r#"{
  "api_version":"v1", "id":"exec_runtime", "name":"Exec Runtime", "version":"1.0.0",
  "kind":"control", "stability":"lab",
  "actions":[{"id":"run","runtime_update":"runtime_apply"}],
  "control":{"main":"control.js","permissions":["exec","kv"]}
}"#,
    );
    let request = sh(r#"printf 'test stderr' >&2; exit 7"#, &[]);
    let request_json = String::from_utf8(veer_gocompat::json::marshal(&request).unwrap()).unwrap();
    write_plugin_control_script(&dir.0, "exec_runtime", &format!(r#"exports.onAction = function () {{ kv.set("result", process.exec({request_json})); }};"#));
    let cfg = test_config(&dir.0);
    let plugin = load_test_plugin_by_id(&cfg, "exec_runtime");
    let db = open_test_db();
    let runtime = new_test_runtime(&db, &cfg);
    runtime.apply_action(&plugin, &plugin.actions[0], b"{}").unwrap();
    let record = kv_data(&db, "exec_runtime", "result").expect("result");
    assert!(record.contains(r#""exit_code":7"#) && record.contains(r#""stderr":"test stderr""#), "exec runtime result = {record}");
    let audits = veer_store::query_rows(&db.db, "SELECT operation, actor, outcome, details_json FROM plugin_audit_logs WHERE plugin_id = ?", &[&"exec_runtime"], |row| {
        Ok((row.string(0)?, row.string(1)?, row.string(2)?, row.string(3)?))
    })
    .unwrap();
    assert_eq!(
        audits,
        vec![(
            "process.exec".to_string(),
            "control".to_string(),
            "error".to_string(),
            r#"{"cancelled":false,"command":"/bin/sh","exit_code":7,"timed_out":false,"truncated":false}"#.to_string()
        )]
    );
    runtime.close_runtime().unwrap();
}
