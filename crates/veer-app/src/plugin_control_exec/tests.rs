//! Ports of plugin_control_exec_test.go and
//! plugin_control_exec_linux_test.go. Go re-ran its test binary as the
//! helper command; libtest prints its own header on stdout, so the helper
//! here is `/bin/sh` (and `cmd.exe` on Windows).

use std::sync::Arc;
use std::time::{Duration, Instant};

use veer_gocompat::json::GoValue;

use super::*;
use crate::model::{Config, LoadedPlugin, PluginControl};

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
    // The retired remote installation switch refuses nothing: plugins come
    // from root on the host only.
    for mode in ["local", "retired_switch", "permission", "registration", "upgrade", "migration", "deadline"] {
        let host = exec_host(if mode == "permission" { &[] } else { &["exec"] });
        match mode {
            "retired_switch" => host.set_cfg(Some(Arc::new(Config { plugins_remote_install_enabled: true, ..Default::default() }))),
            "registration" => host.state.lock().registration_phase = true,
            "upgrade" => host.state.lock().upgrade_phase = true,
            "migration" => host.state.lock().migration_phase = true,
            "deadline" => host.state.lock().execution_deadline = Some(Instant::now() - Duration::from_secs(1)),
            _ => {}
        }
        let result = host.call_plugin_host_method("process.exec", vec![argument.clone()]);
        if mode == "local" || mode == "retired_switch" {
            let (value, _) = result.unwrap_or_else(|err| panic!("{mode} broker error = {err:#}"));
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
        // {work_dir} and files need work_dir; files follow process.start.
        Box::new(|r| r.args = vec!["{work_dir}/x".to_string()].into()),
        Box::new(|r| r.files = vec![PluginProcessFile { name: "a.srs".into(), file: "rulesets/a.srs".into() }].into()),
        Box::new(|r| {
            r.work_dir = true;
            r.files = vec![PluginProcessFile { name: "../a.srs".into(), file: "rulesets/a.srs".into() }].into();
        }),
        Box::new(|r| {
            r.work_dir = true;
            r.files = vec![PluginProcessFile { name: "a.srs".into(), file: "a.srs".into() }].into();
        }),
        Box::new(|r| {
            r.work_dir = true;
            r.files = vec![PluginProcessFile { name: "A.srs".into(), file: "rulesets/a.srs".into() }, PluginProcessFile { name: "a.srs".into(), file: "rulesets/b.srs".into() }].into();
        }),
        Box::new(|r| {
            r.work_dir = true;
            r.files = (0..33).map(|i| PluginProcessFile { name: format!("f{i}"), file: format!("rulesets/f{i}") }).collect::<Vec<_>>().into();
        }),
    ];
    for mutate in mutations {
        let mut request = valid.clone();
        mutate(&mut request);
        assert!(validate_plugin_exec_request(&request).is_err(), "invalid request accepted: {request:?}");
    }
    let mut request = valid.clone();
    request.work_dir = true;
    request.args = vec!["-D".to_string(), "{work_dir}".to_string()].into();
    request.files = vec![PluginProcessFile { name: "veer-rulesets/a.srs".into(), file: "rulesets/a.srs".into() }].into();
    assert!(validate_plugin_exec_request(&request).is_ok());
    // process.start checks its command and argv with these rules; its own
    // work_dir lets `{work_dir}` through.
    let mut start = crate::model::PluginProcessRequest { id: "core".into(), command: valid.command.clone(), args: vec!["-D".to_string(), "{work_dir}".to_string()].into(), ..Default::default() };
    assert_eq!(crate::plugin_control_process::validate_plugin_process_request(&mut start.clone()).unwrap_err().to_string(), "{work_dir} requires work_dir");
    start.work_dir = true;
    crate::plugin_control_process::validate_plugin_process_request(&mut start).unwrap();
    // A request without them marshals as before.
    assert!(!String::from_utf8(json::marshal(&valid).unwrap()).unwrap().contains("work_dir"));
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

/// A work directory (control.exec.work_dir.v1) holds the request's files
/// at their names, checked against the source's SHA-256, and goes away
/// with everything in it; a file that fails its check leaves nothing.
#[test]
fn exec_work_dir_holds_files_and_is_removed() {
    use sha2::{Digest, Sha256};
    let src = crate::db::test_support::TempDir::new();
    let data = b"rule-set bytes";
    std::fs::write(src.join("a.srs"), data).unwrap();
    let sum: String = Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect();
    let open = |file: &str| -> anyhow::Result<(PluginFileInfo, std::fs::File)> {
        let name = file.strip_prefix("rulesets/").ok_or_else(|| anyhow!("file area is not declared"))?;
        let info = PluginFileInfo { area: "rulesets".into(), name: name.into(), bytes: data.len() as i64, sha256: if name == "bad.srs" { "0".repeat(64) } else { sum.clone() }, ..Default::default() };
        Ok((info, std::fs::File::open(src.join("a.srs"))?))
    };
    let files = [PluginProcessFile { name: "veer-rulesets/a.srs".into(), file: "rulesets/a.srs".into() }, PluginProcessFile { name: "GeoSite.dat".into(), file: "rulesets/geo.dat".into() }];
    let work = PluginExecWorkDir::create(&files, &open).unwrap();
    let path = work.path().to_string();
    assert_eq!(std::fs::read(std::path::Path::new(&path).join("veer-rulesets").join("a.srs")).unwrap(), data);
    assert_eq!(std::fs::read(std::path::Path::new(&path).join("GeoSite.dat")).unwrap(), data);
    std::fs::write(std::path::Path::new(&path).join("cache.db"), b"left by the command").unwrap();
    drop(work);
    assert!(std::fs::symlink_metadata(&path).is_err(), "the work directory stayed");
    let bad = [PluginProcessFile { name: "bad.srs".into(), file: "rulesets/bad.srs".into() }];
    let err = PluginExecWorkDir::create(&bad, &open).err().expect("a damaged file was accepted");
    assert!(format!("{err:#}").contains("SHA256"), "{err:#}");
}

/// process.exec with work_dir through the broker: the command runs in the
/// new directory with the plugin's file at its name, `{work_dir}` names
/// the same directory, the directory and what the command made there are
/// gone afterwards, and the audit row counts the files.
#[cfg(unix)]
#[test]
fn exec_work_dir_through_the_broker() {
    use crate::model::PluginFileArea;
    let dir = crate::db::test_support::TempDir::new();
    let cfg = Config { plugins_dir: dir.join("plugins"), ..Default::default() };
    let area = PluginFileArea { area: "rulesets".into(), max_bytes: 1 << 20, max_files: 4, ..Default::default() };
    crate::plugin_file_store::plugin_file_store(Some(&cfg)).unwrap().put("exec_probe", &area, "google.srs", b"google rules").unwrap();
    let mut plugin = LoadedPlugin::default();
    plugin.plugin_manifest_id = "exec_probe".into();
    plugin.plugin_manifest__control = Some(Box::new(PluginControl { permissions: vec!["exec".to_string(), "files".to_string()].into(), files: vec![area].into(), ..Default::default() }));
    let host = PluginControlHost::new_unbound(plugin);
    host.set_cfg(Some(Arc::new(cfg)));
    host.install().unwrap();
    let outside = crate::db::test_support::TempDir::new();
    std::fs::write(outside.join("keep"), b"outside").unwrap();
    let script = r#"printf '%s\n' "$(pwd -P)" "$(cd "$1" && pwd -P)"; cat veer-rulesets/google.srs; echo; touch made; ln -s "$2" escape"#;
    let file = |name: &str, file: &str| GoValue::Object([("name".to_string(), GoValue::String(name.into())), ("file".to_string(), GoValue::String(file.into()))].into_iter().collect());
    let request = |files: Vec<GoValue>| {
        GoValue::Object(
            [
                ("command".to_string(), GoValue::String("/bin/sh".into())),
                ("args".to_string(), GoValue::Array(["-c", script, "exec-test", "{work_dir}", &outside.join("")].iter().map(|a| GoValue::String(a.to_string())).collect())),
                ("work_dir".to_string(), GoValue::Bool(true)),
                ("files".to_string(), GoValue::Array(files)),
            ]
            .into_iter()
            .collect(),
        )
    };
    let (value, _) = host.call_plugin_host_method("process.exec", vec![request(vec![file("veer-rulesets/google.srs", "rulesets/google.srs")])]).unwrap();
    let text = String::from_utf8(veer_gocompat::json::marshal(&value).unwrap()).unwrap();
    let out: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(out["exit_code"], 0, "{text}");
    let lines: Vec<&str> = out["stdout"].as_str().unwrap().lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert_eq!(lines[0], lines[1], "cwd and {{work_dir}} differ");
    assert_eq!(lines[2], "google rules");
    assert!(std::fs::symlink_metadata(lines[0]).is_err(), "the work directory stayed");
    assert!(std::fs::metadata(outside.join("keep")).is_ok(), "the link was followed");
    // A file that is not in the area runs nothing.
    let err = host.call_plugin_host_method("process.exec", vec![request(vec![file("x.srs", "rulesets/missing.srs")])]).unwrap_err();
    assert!(format!("{err:#}").contains("file not found"), "{err:#}");
}
