//! A build without a plugin host has no worker program, so veer itself
//! keeps the programs its plugins start (sing-box, Mihomo): it runs its own
//! file as `veer-process-keeper` (plugin_process_keeper.rs). This test has
//! no harness, because the keeper has to be what `main` becomes first, as
//! in veer_app::main.

fn main() {
    #[cfg(all(target_os = "linux", feature = "linked-plugins", not(feature = "plugin-host")))]
    {
        veer_builtin_plugins::run_keeper_if_invoked();
        linux::veer_keeps_a_program_itself();
        println!("test veer_keeps_a_program_itself ... ok");
    }
}

#[cfg(all(target_os = "linux", feature = "linked-plugins", not(feature = "plugin-host")))]
mod linux {
    use std::time::{Duration, Instant};

    use veer_app::model::PluginProcessRequest;
    use veer_app::plugin_control_process::{PluginManagedProcess, PluginProcessRegistry};
    use veer_app::plugin_process_keeper::{plugin_process_keeper_executable, PLUGIN_PROCESS_KEEPER_ARGV0};

    fn wait(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "{what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn says(process: &PluginManagedProcess, text: &str) -> bool {
        process.stdout.snapshot().0.contains(text)
    }

    fn parent(pid: i64) -> i64 {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        stat[stat.rfind(") ").unwrap() + 2..].split(' ').nth(1).unwrap().parse().unwrap()
    }

    pub fn veer_keeps_a_program_itself() {
        assert_eq!(plugin_process_keeper_executable().unwrap(), "/proc/self/exe");
        let registry = PluginProcessRegistry::empty(None);
        let request = |script: &str| PluginProcessRequest {
            id: "core".into(),
            command: "/bin/sh".into(),
            args: vec!["-c".to_string(), script.to_string()].into(),
            stop_timeout_ms: 2500,
            ..Default::default()
        };

        // Its output arrives, and it ends by itself when asked to.
        let script = "trap 'echo terminated; exit 0' TERM; echo ready $$; while :; do sleep 0.05; done";
        let status = registry.start("one", "v1", request(script), None).unwrap();
        let process = registry.get("one", "core").unwrap();
        wait("the program never said ready", || says(&process, &format!("ready {}", status.pid)));
        let keeper = parent(status.pid);
        assert_eq!(parent(keeper), i64::from(std::process::id()));
        assert_eq!(std::fs::read(format!("/proc/{keeper}/cmdline")).unwrap(), format!("{PLUGIN_PROCESS_KEEPER_ARGV0}\0").as_bytes());
        assert_eq!(std::fs::read_link(format!("/proc/{keeper}/exe")).unwrap(), std::env::current_exe().unwrap());
        let status = registry.stop("one", "core");
        assert!(status.state == "stopped" && status.exit_code == 0, "{status:?}");
        assert!(says(&process, "terminated"));
        wait("the keeper stays", || !std::path::Path::new(&format!("/proc/{keeper}")).exists());

        // One that breaks is started again.
        let mut again = request("echo run; sleep 0.2; exit 9");
        again.restart = "on-failure".into();
        again.max_restarts = 2;
        registry.start("one", "v2", again, None).unwrap();
        let process = registry.get("one", "core").unwrap();
        wait("the program was not started again", || process.snapshot().starts >= 2);
        registry.close_all();
    }
}
