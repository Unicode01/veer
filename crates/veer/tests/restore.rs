//! `veer backup restore` over a real daemon: what run.rs makes of the
//! restore journal, from the start that applies it to the one that undoes
//! it. The daemon runs without root, as nobody when the tests are run as
//! root: it leaves the network of this host alone and answers on its local
//! API socket. VEER_TEST_VEER names the binary when the tests run elsewhere.

#![cfg(target_os = "linux")]

use std::net::TcpListener;
use std::os::unix::fs::{chown, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const NOBODY: u32 = 65534;
const PATIENCE: Duration = Duration::from_secs(60);

struct Install {
    dir: PathBuf,
    /// The user the daemon and its commands run as, when not that of the tests.
    user: Option<u32>,
    daemon: Option<Child>,
}

impl Install {
    fn new(name: &str) -> Install {
        let dir = std::env::temp_dir().join(format!("veer-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let built = std::env::var_os("VEER_TEST_VEER").unwrap_or_else(|| env!("CARGO_BIN_EXE_veer").into());
        let veer = dir.join("veer");
        if std::fs::hard_link(&built, &veer).is_err() {
            std::fs::copy(&built, &veer).unwrap();
        }
        let user = (std::fs::metadata(&dir).unwrap().uid() == 0).then_some(NOBODY);
        if user.is_some() {
            chown(&dir, user, user).unwrap();
        }
        Install { dir, user, daemon: None }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn configure(&self, port: u16) {
        let config = json!({"web_bind": "127.0.0.1", "web_port": port, "api_key": "restore-test-key-0000000001", "max_workers": 1});
        std::fs::write(self.path("config.json"), config.to_string()).unwrap();
        if self.user.is_some() {
            chown(self.path("config.json"), self.user, self.user).unwrap();
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(self.path("veer"));
        command.current_dir(&self.dir).env("VEER_RUNTIME_STATE_DIR", self.path("state")).env("HOME", &self.dir).stdin(Stdio::null());
        if let Some(user) = self.user {
            command.uid(user).gid(user);
        }
        command
    }

    fn start(&mut self) {
        let log = std::fs::File::options().create(true).append(true).open(self.path("daemon.log")).unwrap();
        let mut command = self.command();
        command.stdout(log.try_clone().unwrap()).stderr(log);
        self.daemon = Some(command.spawn().unwrap());
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("daemon.log")).unwrap_or_default()
    }

    fn start_and_serve(&mut self) {
        self.start();
        let since = Instant::now();
        while !self.run(&["api", "/readyz"]).status.success() {
            let ended = self.daemon.as_mut().unwrap().try_wait().unwrap();
            assert!(ended.is_none() && since.elapsed() < PATIENCE, "the daemon does not serve ({ended:?}):\n{}", self.log());
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Waits for the daemon's end: whether it was a clean one.
    fn ended(&mut self) -> bool {
        let mut daemon = self.daemon.take().unwrap();
        let since = Instant::now();
        loop {
            if let Some(status) = daemon.try_wait().unwrap() {
                return status.success();
            }
            if since.elapsed() >= PATIENCE {
                let _ = daemon.kill();
                panic!("the daemon does not end:\n{}", self.log());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn stop(&mut self) {
        let pid = self.daemon.as_ref().unwrap().id().to_string();
        assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
        assert!(self.ended(), "{}", self.log());
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }

    /// What a `veer` command that works prints, and what it warns of.
    fn veer(&self, args: &[&str]) -> (String, String) {
        let output = self.run(args);
        let (stdout, stderr) = (String::from_utf8(output.stdout).unwrap(), String::from_utf8(output.stderr).unwrap());
        assert!(output.status.success(), "veer {args:?}: {stderr}\n{}", self.log());
        (stdout, stderr)
    }

    fn get(&self, path: &str) -> Value {
        serde_json::from_str(&self.veer(&["api", path]).0).unwrap()
    }

    fn add_rule(&self, remark: &str, port: u16) {
        let rule = json!({"in_interface": "lo", "in_ip": "127.0.0.1", "in_port": port, "out_interface": "lo", "out_ip": "127.0.0.1", "out_port": 9, "protocol": "udp", "remark": remark});
        self.veer(&["api", "POST", "/api/rules", "--data", &rule.to_string()]);
    }

    fn rules(&self) -> Vec<String> {
        let rules = self.get("/api/rules");
        let mut remarks: Vec<String> = rules.as_array().unwrap().iter().map(|rule| rule["remark"].as_str().unwrap().to_string()).collect();
        remarks.sort();
        remarks
    }

    fn last_restore(&self) -> Value {
        self.get("/api/settings/backup")["last_restore"].clone()
    }
}

impl Drop for Install {
    fn drop(&mut self) {
        if let Some(mut daemon) = self.daemon.take() {
            let _ = daemon.kill();
            let _ = daemon.wait();
        }
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn a_restore_is_applied_by_the_next_start() {
    let mut install = Install::new("restore-applied");
    install.configure(free_port());
    install.start_and_serve();
    install.add_rule("before", free_port());
    let backup = install.path("backup.tar.gz");
    install.veer(&["backup", "create", "--include-secrets", "--output", text(&backup)]);
    install.add_rule("after", free_port());
    assert_eq!(install.rules(), ["after", "before"]);

    let (stdout, _) = install.veer(&["backup", "restore", text(&backup)]);
    assert!(stdout.contains("waits for the next start"), "{stdout}");
    assert_eq!(install.rules(), ["after", "before"], "nothing changes while it runs");
    install.stop();
    install.start_and_serve();
    assert_eq!(install.rules(), ["before"]);
    let last = install.last_restore();
    assert_eq!(last["outcome"], "applied", "{last}");

    // The state before it is one of the saved ones, and comes back the same way.
    let saved = install.get("/api/settings/backup")["saved"][0]["name"].as_str().unwrap().to_string();
    install.veer(&["backup", "restore", text(&install.path("backups").join(saved))]);
    install.stop();
    install.start_and_serve();
    assert_eq!(install.rules(), ["after", "before"]);
    install.stop();
}

/// The panel's port of the backup is taken by something else: the daemon
/// ends at each start with it, and the third one is with the state before.
#[test]
fn a_restore_the_daemon_cannot_serve_with_is_undone_and_says_why() {
    let mut install = Install::new("restore-undone");
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    install.configure(taken.local_addr().unwrap().port());
    let backup = install.path("backup.tar.gz");
    // The database the backup is of: made by a start that gets no further.
    install.start();
    assert!(!install.ended());
    install.veer(&["backup", "create", "--include-secrets", "--output", text(&backup)]);

    let port = free_port();
    install.configure(port);
    install.start_and_serve();
    install.add_rule("mine", free_port());
    let (stdout, stderr) = install.veer(&["backup", "restore", "--panel-access", text(&backup)]);
    assert!(stdout.contains("the panel will be at") && stderr.contains("only for this host"), "{stdout}{stderr}");
    install.stop();
    for _ in 0..2 {
        install.start();
        assert!(!install.ended(), "{}", install.log());
    }
    install.start_and_serve();
    assert_eq!(install.rules(), ["mine"]);
    let config: Value = serde_json::from_slice(&std::fs::read(install.path("config.json")).unwrap()).unwrap();
    assert_eq!(config["web_port"], port);
    let last = install.last_restore();
    assert_eq!(last["outcome"], "rolled_back", "{last}");
    let why = last["error"].as_str().unwrap();
    assert!(why.contains("start api") && why.contains("in use"), "{why}");
    let (stdout, _) = install.veer(&["backup", "status"]);
    assert!(stdout.contains("in use"), "{stdout}");
    install.stop();
}
