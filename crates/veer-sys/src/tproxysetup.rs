//! Port of internal/tproxysetup (setup_linux.go, setup_other.go): the
//! policy route, local route and iptables mangle rules that transparent
//! (TPROXY-style) userspace forwarding needs, added once and removed again
//! only if Veer added them.

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(not(target_os = "linux"))]
pub fn ensure_routing() -> anyhow::Result<()> {
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn cleanup_routing() -> anyhow::Result<()> {
    Ok(())
}

/// Go `LastError`: the error of the last failed `EnsureRouting`, as text.
#[cfg(not(target_os = "linux"))]
pub fn last_error() -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::{Mutex, RwLock};

    use anyhow::{anyhow, Result};
    use veer_gocompat::log;

    use crate::cmdexec::{self, CommandResult};
    use crate::ipcmd;

    pub(crate) const TPROXY_TABLE: &str = "198";
    pub(crate) const TPROXY_MARK: &str = "0x1/0x1";

    const DEFAULT_IPTABLES_CANDIDATES: [&str; 7] =
        ["iptables", "iptables-nft", "iptables-legacy", "/sbin/iptables", "/usr/sbin/iptables", "/bin/iptables", "/usr/bin/iptables"];

    #[derive(Default)]
    pub(crate) struct State {
        pub(crate) done: bool,
        pub(crate) dirty: bool,
        /// The text of the last setup error (Go keeps the joined error).
        pub(crate) last_error: Option<String>,
        pub(crate) rule_owned: bool,
        pub(crate) route_owned: bool,
        pub(crate) tcp_owned: bool,
        pub(crate) udp_owned: bool,
    }

    impl State {
        fn update_dirty(&mut self) {
            self.dirty = self.rule_owned || self.route_owned || self.tcp_owned || self.udp_owned;
        }
    }

    pub(crate) static STATE: Mutex<State> =
        Mutex::new(State { done: false, dirty: false, last_error: None, rule_owned: false, route_owned: false, tcp_owned: false, udp_owned: false });

    pub(crate) static IPTABLES_CANDIDATES: RwLock<Option<Vec<String>>> = RwLock::new(None);
    pub(crate) static COMMAND_OUTPUT: RwLock<Option<ipcmd::CommandOutputFn>> = RwLock::new(None);

    fn iptables_candidates() -> Vec<String> {
        match IPTABLES_CANDIDATES.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(c) => c.clone(),
            None => DEFAULT_IPTABLES_CANDIDATES.iter().map(|s| s.to_string()).collect(),
        }
    }

    pub(crate) fn command_output(name: &str, args: &[String]) -> CommandResult {
        let hook = COMMAND_OUTPUT.read().unwrap_or_else(|e| e.into_inner()).clone();
        match hook {
            Some(f) => f(name, args),
            None => cmdexec::combined_output(name, args),
        }
    }

    /// Go `EnsureRouting`. On failure everything this call added is removed
    /// again and the error is kept for [`last_error`].
    pub fn ensure_routing() -> Result<()> {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if st.done {
            return Ok(());
        }
        let mut setup_errs: Vec<anyhow::Error> = Vec::new();
        if !ip_rule_exists() {
            match ipcmd::run(&["rule", "add", "fwmark", TPROXY_MARK, "lookup", TPROXY_TABLE]) {
                Err(err) => {
                    log::printf!("transparent: ip rule add: {err:#}");
                    setup_errs.push(err);
                }
                Ok(()) => {
                    st.rule_owned = true;
                    st.update_dirty();
                    log::printf!("transparent: added ip rule fwmark -> table {TPROXY_TABLE}");
                }
            }
        }
        if !ip_route_exists() {
            match ipcmd::run(&["route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", TPROXY_TABLE]) {
                Err(err) => {
                    log::printf!("transparent: ip route replace: {err:#}");
                    setup_errs.push(err);
                }
                Ok(()) => {
                    st.route_owned = true;
                    st.update_dirty();
                    log::printf!("transparent: local route in table {TPROXY_TABLE} ready");
                }
            }
        }
        for proto in ["tcp", "udp"] {
            match ensure_iptables_rule(proto) {
                Err(err) => {
                    log::printf!("transparent: iptables {proto} rule: {err:#}");
                    setup_errs.push(err);
                }
                Ok(true) => {
                    if proto == "tcp" {
                        st.tcp_owned = true;
                    } else {
                        st.udp_owned = true;
                    }
                    st.update_dirty();
                }
                Ok(false) => {}
            }
        }
        if !setup_errs.is_empty() {
            let text = cmdexec::join_errors(&setup_errs);
            log::printf!("transparent: routing setup incomplete: {text}");
            st.last_error = Some(text.clone());
            cleanup_routing_locked(&mut st, false);
            return Err(anyhow!("{text}"));
        }
        st.done = true;
        st.last_error = None;
        log::println!("transparent: routing setup complete");
        Ok(())
    }

    /// Go `CleanupRouting`: removes what [`ensure_routing`] added.
    pub fn cleanup_routing() -> Result<()> {
        let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
        if !st.done && !st.dirty {
            return Ok(());
        }
        cleanup_routing_locked(&mut st, true);
        log::println!("transparent: routing cleanup complete");
        Ok(())
    }

    /// Go `LastError`: the error of the last failed setup.
    pub fn last_error() -> Option<String> {
        STATE.lock().unwrap_or_else(|e| e.into_inner()).last_error.clone()
    }

    fn ip_rule_exists() -> bool {
        let Ok(out) = ipcmd::output(&["rule", "show"]) else {
            return false;
        };
        String::from_utf8_lossy(&out)
            .split('\n')
            .any(|line| line.contains("fwmark") && line.contains(TPROXY_MARK) && line.contains(&format!("lookup {TPROXY_TABLE}")))
    }

    fn ip_route_exists() -> bool {
        let Ok(out) = ipcmd::output(&["route", "show", "table", TPROXY_TABLE]) else {
            return false;
        };
        String::from_utf8_lossy(&out).split('\n').map(str::trim).any(|line| {
            line.contains("local") && line.contains("dev lo") && (line.contains("default") || line.contains("0.0.0.0/0"))
        })
    }

    fn mangle_rule_args(op: &str, proto: &str) -> Vec<String> {
        ["-t", "mangle", op, "PREROUTING", "-p", proto, "-m", "socket", "--transparent", "-j", "MARK", "--set-mark", TPROXY_MARK]
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    /// Adds the mangle rule unless it exists; true when this call added it.
    fn ensure_iptables_rule(proto: &str) -> Result<bool> {
        let candidates = iptables_candidates();
        if run_cmd_any(&candidates, &mangle_rule_args("-C", proto)).is_ok() {
            return Ok(false);
        }
        let name = run_cmd_any(&candidates, &mangle_rule_args("-A", proto))?.0;
        log::printf!("transparent: added {} mangle PREROUTING {proto} rule", cmdexec::command_base_name(&name));
        Ok(true)
    }

    fn remove_iptables_rule(proto: &str) {
        let _ = run_cmd_any(&iptables_candidates(), &mangle_rule_args("-D", proto));
    }

    fn cleanup_routing_locked(st: &mut State, clear_last_error: bool) {
        if st.tcp_owned {
            remove_iptables_rule("tcp");
        }
        if st.udp_owned {
            remove_iptables_rule("udp");
        }
        if st.route_owned {
            let _ = ipcmd::run(&["route", "del", "local", "0.0.0.0/0", "dev", "lo", "table", TPROXY_TABLE]);
        }
        if st.rule_owned {
            let _ = ipcmd::run(&["rule", "del", "fwmark", TPROXY_MARK, "lookup", TPROXY_TABLE]);
        }
        st.done = false;
        st.rule_owned = false;
        st.route_owned = false;
        st.tcp_owned = false;
        st.udp_owned = false;
        st.update_dirty();
        if clear_last_error {
            st.last_error = None;
        }
    }

    /// Go `runCmdAny` with `runCmd`'s error formatting folded in: the first
    /// candidate that succeeds gives its name and output.
    fn run_cmd_any(candidates: &[String], args: &[String]) -> Result<(String, Vec<u8>)> {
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
            return Err(anyhow!("no command candidates configured"));
        }
        Err(anyhow!("no compatible command succeeded: {}", cmdexec::join_errors(&errs)))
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

    /// Test hook: replaces the iptables candidates and the command runner
    /// (and routes ipcmd's runner through it), resetting the state; dropping
    /// the guard restores everything. Hold [`ipcmd::test_lock`].
    #[cfg(test)]
    pub(crate) fn reset_transparent_test_state(ip_candidates: Vec<String>, iptables: Vec<String>, output: ipcmd::CommandOutputFn) -> impl Drop {
        struct Guard(Vec<ipcmd::Restore>, Option<Vec<String>>, Option<ipcmd::CommandOutputFn>);
        impl Drop for Guard {
            fn drop(&mut self) {
                *IPTABLES_CANDIDATES.write().unwrap() = self.1.take();
                *COMMAND_OUTPUT.write().unwrap() = self.2.take();
                *STATE.lock().unwrap() = State::default();
                self.0.clear();
            }
        }
        let old_iptables = IPTABLES_CANDIDATES.write().unwrap().replace(iptables);
        let old_output = COMMAND_OUTPUT.write().unwrap().replace(output);
        *STATE.lock().unwrap() = State::default();
        let restores = vec![
            ipcmd::set_candidates_for_test(ip_candidates),
            ipcmd::set_command_output_for_test(std::sync::Arc::new(command_output)),
        ];
        Guard(restores, old_iptables, old_output)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use anyhow::anyhow;

    use super::linux::*;
    use crate::cmdexec::CommandResult;
    use crate::ipcmd::tests::{fake_command_path, TempDir};
    use crate::ipcmd::test_lock;

    fn base(name: &str) -> String {
        Path::new(name).file_name().unwrap().to_string_lossy().into_owned()
    }

    fn has(args: &[String], flag: &str) -> bool {
        args.iter().any(|a| a == flag)
    }

    #[test]
    fn ensure_routing_falls_back_across_command_candidates() {
        let _serial = test_lock();
        let dir = TempDir::new("tproxy");
        let ip = fake_command_path(&dir.0, "ip");
        let bad = fake_command_path(&dir.0, "iptables-bad");
        let good = fake_command_path(&dir.0, "iptables-good");
        let good_adds = Arc::new(AtomicUsize::new(0));
        let bad_attempts = Arc::new(AtomicUsize::new(0));
        let (adds, attempts) = (good_adds.clone(), bad_attempts.clone());
        let _state = reset_transparent_test_state(
            vec![ip],
            vec![bad, good],
            Arc::new(move |name, args| match base(name).as_str() {
                "ip" => CommandResult::ok(Vec::new()),
                "iptables-bad" => {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    CommandResult::err(b"socket match unavailable".to_vec(), anyhow!("exit status 1"))
                }
                "iptables-good" if has(args, "-C") => CommandResult::err(b"rule does not exist".to_vec(), anyhow!("exit status 1")),
                "iptables-good" if has(args, "-A") => {
                    adds.fetch_add(1, Ordering::SeqCst);
                    CommandResult::ok(Vec::new())
                }
                _ => CommandResult::err(Vec::new(), anyhow!("unexpected command")),
            }),
        );

        ensure_routing().expect("EnsureRouting()");
        assert!(STATE.lock().unwrap().done, "transparentSetupDone = false, want true");
        assert!(bad_attempts.load(Ordering::SeqCst) > 0, "bad iptables candidate was not attempted");
        assert_eq!(good_adds.load(Ordering::SeqCst), 2, "good iptables add count");
    }

    #[test]
    fn ensure_routing_failure_does_not_mark_setup_done() {
        let _serial = test_lock();
        let dir = TempDir::new("tproxy");
        let ip = fake_command_path(&dir.0, "ip");
        let iptables = fake_command_path(&dir.0, "iptables");
        let allow_add = Arc::new(AtomicBool::new(false));
        let add_attempts = Arc::new(AtomicUsize::new(0));
        let (allow, attempts) = (allow_add.clone(), add_attempts.clone());
        let _state = reset_transparent_test_state(
            vec![ip],
            vec![iptables],
            Arc::new(move |name, args| match base(name).as_str() {
                "ip" => CommandResult::ok(Vec::new()),
                "iptables" if has(args, "-C") => CommandResult::err(b"rule does not exist".to_vec(), anyhow!("exit status 1")),
                "iptables" if has(args, "-A") => {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    if !allow.load(Ordering::SeqCst) {
                        return CommandResult::err(b"socket match unavailable".to_vec(), anyhow!("exit status 1"));
                    }
                    CommandResult::ok(Vec::new())
                }
                _ => CommandResult::err(Vec::new(), anyhow!("unexpected command")),
            }),
        );

        assert!(ensure_routing().is_err(), "EnsureRouting() error = nil, want setup failure");
        assert!(!STATE.lock().unwrap().done, "transparentSetupDone = true after failure");
        assert!(last_error().is_some(), "LastError() = nil after failure");

        allow_add.store(true, Ordering::SeqCst);
        ensure_routing().expect("EnsureRouting() retry");
        assert!(STATE.lock().unwrap().done, "transparentSetupDone = false after retry");
        assert_eq!(last_error(), None, "LastError() after retry");
        assert!(add_attempts.load(Ordering::SeqCst) >= 4, "iptables add attempts = {}, want retry attempts", add_attempts.load(Ordering::SeqCst));
    }

    #[test]
    fn ensure_routing_failure_rolls_back_owned_ip_state() {
        let _serial = test_lock();
        let dir = TempDir::new("tproxy");
        let ip = fake_command_path(&dir.0, "ip");
        let commands = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen = commands.clone();
        let _state = reset_transparent_test_state(
            vec![ip],
            Vec::new(),
            Arc::new(move |name, args| {
                seen.lock().unwrap().push(format!("{} {}", base(name), args.join(" ")));
                match base(name).as_str() {
                    "ip" => CommandResult::ok(Vec::new()),
                    _ => CommandResult::err(Vec::new(), anyhow!("unexpected command")),
                }
            }),
        );

        let err = ensure_routing().expect_err("EnsureRouting() error = nil, want iptables setup failure");
        assert_eq!(err.to_string(), "no command candidates configured\nno command candidates configured");
        let st = STATE.lock().unwrap();
        assert!(!st.done, "transparentSetupDone = true after failure");
        assert!(!st.dirty, "transparentSetupDirty = true after rollback");
        drop(st);
        assert!(last_error().is_some(), "LastError() = nil after failure");

        let joined = commands.lock().unwrap().join("\n");
        for want in [
            format!("ip rule add fwmark {TPROXY_MARK} lookup {TPROXY_TABLE}"),
            format!("ip route replace local 0.0.0.0/0 dev lo table {TPROXY_TABLE}"),
            format!("ip route del local 0.0.0.0/0 dev lo table {TPROXY_TABLE}"),
            format!("ip rule del fwmark {TPROXY_MARK} lookup {TPROXY_TABLE}"),
        ] {
            assert!(joined.contains(&want), "commands = {joined:?}, missing {want:?}");
        }
    }
}
