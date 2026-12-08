//! Port of internal/ipcmd/ipcmd.go: runs iproute2's `ip`, trying each
//! candidate path until one succeeds.

use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use anyhow::{anyhow, Result};

use crate::cmdexec::{self, CommandResult};

/// Go `ipcmd.Check`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Check {
    pub available: bool,
    pub reason: String,
}

/// Go `ipcmd.ProbeResult`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeResult {
    pub path: String,
    pub command: Check,
    pub rule_show: Check,
    pub route_show: Check,
}

/// The runner of a resolved command: Go's `commandOutput` hook.
pub type CommandOutputFn = Arc<dyn Fn(&str, &[String]) -> CommandResult + Send + Sync>;

const DEFAULT_CANDIDATES: [&str; 5] = ["ip", "/sbin/ip", "/usr/sbin/ip", "/bin/ip", "/usr/bin/ip"];

static COMMAND_CANDIDATES: RwLock<Option<Vec<String>>> = RwLock::new(None);
static COMMAND_OUTPUT: RwLock<Option<CommandOutputFn>> = RwLock::new(None);

fn command_candidates() -> Vec<String> {
    let guard = COMMAND_CANDIDATES.read().unwrap_or_else(|e| e.into_inner());
    match guard.as_ref() {
        Some(candidates) => candidates.clone(),
        None => DEFAULT_CANDIDATES.iter().map(|s| s.to_string()).collect(),
    }
}

fn command_output(name: &str, args: &[String]) -> CommandResult {
    let hook = COMMAND_OUTPUT.read().unwrap_or_else(|e| e.into_inner()).clone();
    match hook {
        Some(f) => f(name, args),
        None => cmdexec::combined_output(name, args),
    }
}

fn to_args(args: &[&str]) -> Vec<String> {
    args.iter().map(|s| s.to_string()).collect()
}

/// Go `ipcmd.Run`.
pub fn run(args: &[&str]) -> Result<()> {
    run_any(&command_candidates(), &to_args(args)).map(|_| ())
}

/// Go `ipcmd.Output`.
pub fn output(args: &[&str]) -> Result<Vec<u8>> {
    run_any(&command_candidates(), &to_args(args)).map(|(_, out)| out)
}

/// Go `ipcmd.Probe`.
pub fn probe() -> ProbeResult {
    let mut result = ProbeResult::default();
    let path = match resolve_any(&command_candidates()) {
        Ok(path) => path,
        Err(err) => {
            result.command = Check { available: false, reason: format!("{err:#}") };
            result.rule_show = Check { available: false, reason: "ip command unavailable".into() };
            result.route_show = Check { available: false, reason: "ip command unavailable".into() };
            return result;
        }
    };
    result.path = path;
    result.command = Check { available: true, reason: String::new() };
    result.rule_show = match output(&["rule", "show"]) {
        Err(err) => Check { available: false, reason: format!("{err:#}") },
        Ok(_) => Check { available: true, reason: String::new() },
    };
    result.route_show = match output(&["route", "show"]) {
        Err(err) => Check { available: false, reason: format!("{err:#}") },
        Ok(_) => Check { available: true, reason: String::new() },
    };
    result
}

/// Restores what a `set_*_for_test` call replaced when dropped (Go returns
/// a restore function).
#[must_use]
pub struct Restore(Option<Box<dyn FnOnce() + Send>>);

impl Drop for Restore {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// Go `SetCandidatesForTest`. Tests swapping this global state must not
/// run concurrently: hold [`test_lock`].
pub fn set_candidates_for_test(candidates: Vec<String>) -> Restore {
    let old = COMMAND_CANDIDATES.write().unwrap_or_else(|e| e.into_inner()).replace(candidates);
    Restore(Some(Box::new(move || *COMMAND_CANDIDATES.write().unwrap_or_else(|e| e.into_inner()) = old)))
}

/// Go `SetCommandOutputForTest`.
pub fn set_command_output_for_test(f: CommandOutputFn) -> Restore {
    let old = COMMAND_OUTPUT.write().unwrap_or_else(|e| e.into_inner()).replace(f);
    Restore(Some(Box::new(move || *COMMAND_OUTPUT.write().unwrap_or_else(|e| e.into_inner()) = old)))
}

static TEST_LOCK: Mutex<()> = Mutex::new(());

/// Serializes the tests that replace this package's (and tproxysetup's)
/// globals; Go runs a package's tests one after another.
pub fn test_lock() -> MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn run_any(candidates: &[String], args: &[String]) -> Result<(String, Vec<u8>)> {
    let mut errs: Vec<anyhow::Error> = Vec::new();
    for candidate in candidates {
        let name = match cmdexec::resolve_command(candidate) {
            Ok(name) => name,
            Err(err) => {
                errs.push(err);
                continue;
            }
        };
        let result = command_output(&name, args);
        match result.error {
            None => return Ok((name, result.output)),
            Some(err) => errs.push(format_cmd_error(&name, args, &result.output, &err)),
        }
    }
    if errs.is_empty() {
        return Err(anyhow!("no ip command candidates configured"));
    }
    Err(anyhow!("no compatible ip command succeeded: {}", cmdexec::join_errors(&errs)))
}

fn resolve_any(candidates: &[String]) -> Result<String> {
    let mut errs: Vec<anyhow::Error> = Vec::new();
    for candidate in candidates {
        match cmdexec::resolve_command(candidate) {
            Ok(name) => return Ok(name),
            Err(err) => errs.push(err),
        }
    }
    if errs.is_empty() {
        return Err(anyhow!("no ip command candidates configured"));
    }
    Err(anyhow!("no ip command candidate found: {}", cmdexec::join_errors(&errs)))
}

fn format_cmd_error(name: &str, args: &[String], out: &[u8], err: &anyhow::Error) -> anyhow::Error {
    let output = String::from_utf8_lossy(out);
    let output = cmdexec::trim_space(&output);
    let base = cmdexec::command_base_name(name);
    if output.is_empty() {
        return anyhow!("{base} {}: {err:#}", args.join(" "));
    }
    anyhow!("{base} {}: {output} ({err:#})", args.join(" "))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// A temporary directory removed on drop (Go `t.TempDir()`).
    pub(crate) struct TempDir(pub PathBuf);

    impl TempDir {
        pub(crate) fn new(label: &str) -> TempDir {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!("veer-sys-{label}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn fake_command_path(dir: &Path, name: &str) -> String {
        let path = dir.join(name);
        std::fs::write(&path, "#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        path.to_string_lossy().into_owned()
    }

    fn base(name: &str) -> String {
        Path::new(name).file_name().unwrap().to_string_lossy().into_owned()
    }

    #[test]
    fn output_falls_back_across_candidates() {
        let _serial = test_lock();
        let dir = TempDir::new("ipcmd");
        let bad = fake_command_path(&dir.0, "ip-bad");
        let good = fake_command_path(&dir.0, "ip-good");
        let _candidates = set_candidates_for_test(vec![bad, good]);
        let bad_attempts = Arc::new(AtomicUsize::new(0));
        let attempts = bad_attempts.clone();
        let _output = set_command_output_for_test(Arc::new(move |name, args| match base(name).as_str() {
            "ip-bad" => {
                attempts.fetch_add(1, Ordering::SeqCst);
                CommandResult::err(b"unsupported".to_vec(), anyhow!("exit status 1"))
            }
            "ip-good" => {
                assert_eq!(args, ["rule", "show"], "args");
                CommandResult::ok(b"0: from all lookup local\n".to_vec())
            }
            other => panic!("unexpected command {other:?}"),
        }));

        let out = output(&["rule", "show"]).expect("Output()");
        assert_eq!(out, b"0: from all lookup local\n");
        assert_eq!(bad_attempts.load(Ordering::SeqCst), 1, "bad attempts");
    }

    #[test]
    fn probe_reports_route_command_support() {
        let _serial = test_lock();
        let dir = TempDir::new("ipcmd");
        let ip = fake_command_path(&dir.0, "ip");
        let _candidates = set_candidates_for_test(vec![ip]);
        let _output = set_command_output_for_test(Arc::new(|_, args| match args {
            [a, b] if a == "rule" && b == "show" => CommandResult::ok(b"rules".to_vec()),
            [a, b] if a == "route" && b == "show" => CommandResult::ok(b"routes".to_vec()),
            _ => panic!("unexpected args {args:?}"),
        }));

        let probe = probe();
        assert!(probe.command.available && probe.rule_show.available && probe.route_show.available, "Probe() = {probe:?}");
        assert_eq!(base(&probe.path), "ip");
    }

    #[test]
    fn errors_read_like_go() {
        let _serial = test_lock();
        let dir = TempDir::new("ipcmd");
        let ip = fake_command_path(&dir.0, "ip");
        let missing = dir.0.join("missing-ip").to_string_lossy().into_owned();
        let _candidates = set_candidates_for_test(vec![missing.clone(), ip]);
        let _output = set_command_output_for_test(Arc::new(|_, _| CommandResult::err(b" RTNETLINK answers: File exists \n".to_vec(), anyhow!("exit status 2"))));
        let err = run(&["route", "add", "x"]).unwrap_err();
        assert_eq!(
            format!("{err:#}"),
            format!("no compatible ip command succeeded: {missing} not found\nip route add x: RTNETLINK answers: File exists (exit status 2)")
        );
        let _none = set_candidates_for_test(Vec::new());
        assert_eq!(run(&["rule", "show"]).unwrap_err().to_string(), "no ip command candidates configured");
        let probe = probe();
        assert_eq!(probe.command.reason, "no ip command candidates configured");
        assert_eq!(probe.rule_show.reason, "ip command unavailable");
    }
}
