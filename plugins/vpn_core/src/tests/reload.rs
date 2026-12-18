//! A remote rule set that changed reaches the running cores (DESIGN-V2.md
//! §4.10): without a restart where the core can do that, with one where not.

use super::*;

/// One control API request a test saw: method, path and whether it carried
/// the core's secret.
type Asked = Arc<Mutex<Vec<(String, String, bool)>>>;
type Answer = Arc<Mutex<Box<dyn Fn(&str, &str) -> Result<Value, String> + Send>>>;

const URL: &str = "https://rules.example/";

struct Rules {
    h: Env,
    served: Served,
    asked: Asked,
    answer: Answer,
    /// What the core wrote to stderr after the cursor `seen`.
    log: Arc<Mutex<(String, String)>>,
}

impl Rules {
    /// An applied exit with `config` (a set_core_config payload) whose rule
    /// sets `names` have remote sources.
    fn new(driver: &str, names: &'static [&'static str], config: Value) -> Rules {
        let mut h = vpn_files(driver, names);
        let (served, _, _) = serve_rule_downloads(&h);
        let asked = Asked::default();
        let answer: Answer = Arc::new(Mutex::new(Box::new(|_, _| Err("dial tcp: connect: connection refused".into()))));
        let log = Arc::new(Mutex::new((String::new(), String::new())));
        let (s, a, w) = (served.clone(), asked.clone(), answer.clone());
        let world = h.w.clone();
        h.fake().adapter("net.http.request", move |args| {
            let request = &args[0];
            let url = js::string(&request["url"]);
            let Some((_, path)) = url.strip_prefix("http://127.0.0.1:").and_then(|rest| rest.split_once('/')) else {
                return s.lock().unwrap().get(&url).cloned().unwrap_or_else(|| Err("no route to host".into()));
            };
            assert_eq!(request["interface"], "lo");
            assert!(js::number(&request["timeout_ms"]) <= 3000.0, "{request}");
            let method = js::string(&request["method"]);
            let secret = world.lock().unwrap().secrets.get("ctl_default").cloned().unwrap_or_default();
            let authorized = !secret.is_empty() && request["headers"]["Authorization"] == json!(format!("Bearer {secret}"));
            a.lock().unwrap().push((method.clone(), path.to_string(), authorized));
            w.lock().unwrap()(&method, path)
        });
        let l = log.clone();
        h.fake().adapter("process.logs", move |args| {
            let (before, after) = l.lock().unwrap().clone();
            Ok(match args.get(1).map(|o| o["since"].clone()) {
                None => json!({"stdout": "", "stderr": before, "next": "seen", "truncated": false}),
                Some(since) => {
                    assert_eq!(since, "seen");
                    json!({"stdout": "", "stderr": after, "next": "later", "truncated": false})
                }
            })
        });
        h.act("set_core_config", config);
        h.apply();
        assert_eq!(h.specs().len(), 1);
        for name in names {
            h.act("ruleset_source_save", json!({"name": name, "url": format!("{URL}{name}"), "interval_hours": 24}));
        }
        Rules { h, served, asked, answer, log }
    }

    fn api(&self, answer: impl Fn(&str, &str) -> Result<Value, String> + Send + 'static) {
        *self.answer.lock().unwrap() = Box::new(answer);
    }

    /// Downloads `content` as `name`; the record after it.
    fn update(&mut self, name: &str, content: &[u8]) -> Value {
        self.served.lock().unwrap().insert(format!("{URL}{name}"), Ok(json!({"status_code": 200, "body_hex": hex(content), "body_text": String::from_utf8_lossy(content)})));
        self.asked.lock().unwrap().clear();
        shift_clock(1000.0);
        self.h.act("ruleset_update", json!({"name": name}));
        let record = self.h.fake().data("ruleset_sources", &name.to_ascii_lowercase());
        assert_eq!(record["state"], "ready", "{record}");
        record
    }

    /// The core still runs as it was started, with `starts` starts asked for
    /// (one more than before: that is how the new file gets to it).
    fn assert_kept_running(&self, starts: usize) {
        let specs = self.h.specs();
        assert_eq!(specs.len(), starts);
        assert_eq!(specs[starts - 1], specs[0], "the specification that runs");
        assert_eq!((self.h.proc("default")["starts"].clone(), self.h.proc("default")["started_at"].clone()), (json!(1), json!(1000)));
    }

    /// The core stopped, and the repair starts it again.
    fn assert_restarted(&mut self, record: &Value) {
        assert_eq!((&record["restarted"], &record["reloaded"], &record["refused"]), (&json!(["default"]), &json!([]), &json!([])), "{record}");
        assert!(self.h.proc("default").is_null(), "the core stopped");
        self.h.timer("tunnel_event");
        assert!(!self.h.proc("default").is_null(), "the repair started it again");
    }
}

fn links(driver: &str, rule_sets: Value) -> Value {
    json!({"format": "links", "driver": driver, "value": import_links(), "selected": 0, "rule_sets": rule_sets})
}

fn version(text: &'static str) -> impl Fn(&str, &str) -> Result<Value, String> + Send {
    move |method, path| {
        assert_eq!((method, path), ("GET", "version"));
        Ok(json!({"status_code": 200, "body_text": json!({"version": text, "premium": true}).to_string()}))
    }
}

#[test]
fn sing_box_loads_a_changed_rule_set_without_a_restart() {
    let mut r = Rules::new("sing_box", &["ads.srs", "direct.json"], links("sing_box", json!([{"file": "ads.srs", "target": "REJECT"}, {"file": "direct.json", "target": "DIRECT"}])));
    r.api(version("sing-box 1.14.4"));
    let record = r.update("ads.srs", b"SRS\x03one");
    assert_eq!((&record["reloaded"], &record["restarted"], &record["refused"]), (&json!(["default"]), &json!([]), &json!([])));
    r.assert_kept_running(2);
    assert_eq!(*r.asked.lock().unwrap(), [("GET".into(), "version".into(), true)]);
    // A source-format rule set reloads the same way; the same content again
    // reaches no core.
    let record = r.update("direct.json", br#"{"version":3,"rules":[]}"#);
    assert_eq!(record["reloaded"], json!(["default"]));
    r.assert_kept_running(3);
    let record = r.update("direct.json", br#"{"version":3,"rules":[]}"#);
    assert_eq!((&record["changed"], &record["refused"]), (&json!(false), &json!([])));
    assert!(r.asked.lock().unwrap().is_empty());
    r.assert_kept_running(3);
}

#[test]
fn sing_box_that_refuses_a_rule_set_keeps_running_and_the_record_says_so() {
    let mut r = Rules::new("sing_box", &["ads.srs"], links("sing_box", json!([{"file": "ads.srs", "target": "REJECT"}])));
    r.api(version("sing-box 1.14.4"));
    r.log.lock().unwrap().1 = "ERROR[0042] reload rule-set ads.srs: unsupported version: 9\n".into();
    let record = r.update("ads.srs", b"SRS\x09bad");
    let refused = json!([{"key": "default", "error": "reload rule-set ads.srs: unsupported version: 9", "started_at": 1000}]);
    assert_eq!((&record["reloaded"], &record["restarted"], &record["refused"]), (&json!([]), &json!([]), &refused));
    r.assert_kept_running(2);
    // Still so while that run goes on, though the content is the same.
    assert_eq!(r.update("ads.srs", b"SRS\x09bad")["refused"], refused);
    // A core that started since then has read the file.
    r.h.proc_mut("default", |p| p["started_at"] = json!(5000));
    assert_eq!(r.update("ads.srs", b"SRS\x09bad")["refused"], json!([]));
    // Good content again.
    r.h.proc_mut("default", |p| p["started_at"] = json!(1000));
    r.log.lock().unwrap().1.clear();
    let record = r.update("ads.srs", b"SRS\x03good");
    assert_eq!((&record["reloaded"], &record["refused"]), (&json!(["default"]), &json!([])));
}

#[test]
fn sing_box_that_does_not_watch_its_files_restarts() {
    let config = || links("sing_box", json!([{"file": "ads.srs", "target": "REJECT"}]));
    // Too old.
    let mut r = Rules::new("sing_box", &["ads.srs"], config());
    r.api(version("sing-box 1.9.7"));
    let record = r.update("ads.srs", b"SRS\x01one");
    r.assert_restarted(&record);
    // Its watcher did not start.
    let mut r = Rules::new("sing_box", &["ads.srs"], config());
    r.api(version("sing-box 1.14.4"));
    r.log.lock().unwrap().0 = "ERROR[0000] router: watch rule-set file: too many open files\n".into();
    let record = r.update("ads.srs", b"SRS\x01one");
    r.assert_restarted(&record);
    // No control API: the installed version tells, when the core runs it.
    for (path, installed, reloads) in [(true, "1.14.4", true), (true, "1.8.0", false), (true, "local-0a1b2c3d4e5f", false), (false, "1.14.4", false)] {
        let mut r = Rules::new("sing_box", &["ads.srs"], config());
        let running = if path { r.h.lease()["plan"]["core_path"].clone() } else { json!("/elsewhere/sing-box") };
        assert!(!js::string(&running).is_empty());
        r.h.fake().adapter("process.binaryStatus", move |_| Ok(json!({"id": "sing_box", "path": running, "version": installed, "versions": []})));
        let record = r.update("ads.srs", b"SRS\x01one");
        if reloads {
            assert_eq!(record["reloaded"], json!(["default"]), "{installed}");
            r.assert_kept_running(2);
        } else {
            r.assert_restarted(&record);
        }
    }
}

/// Mihomo's control API with these rule providers: name and vehicle.
fn providers(list: &'static [(&'static str, &'static str)], put: i64, message: &'static str) -> impl Fn(&str, &str) -> Result<Value, String> + Send {
    move |method, path| match (method, path) {
        ("GET", "providers/rules") => {
            let items: veer_plugin::Map<String, Value> = list.iter().map(|(name, vehicle)| (name.to_string(), json!({"name": name, "type": "Rule", "vehicleType": vehicle, "ruleCount": 1}))).collect();
            Ok(json!({"status_code": 200, "body_text": json!({"providers": items}).to_string()}))
        }
        ("PUT", _) => Ok(json!({"status_code": put, "body_text": if message.is_empty() { String::new() } else { json!({"message": message}).to_string() }})),
        _ => panic!("{method} {path}"),
    }
}

#[test]
fn mihomo_reloads_the_rule_provider_over_its_control_api() {
    let mut r = Rules::new("mihomo", &["cn.mrs", "GeoSite.dat"], links("mihomo", json!([{"file": "cn.mrs", "behavior": "domain", "target": "DIRECT"}, {"file": "GeoSite.dat", "value": "cn", "target": "DIRECT"}])));
    r.api(providers(&[("cn.mrs", "File")], 204, ""));
    let record = r.update("cn.mrs", &[0x28, 0xb5, 0x2f, 0xfd, 1]);
    assert_eq!((&record["reloaded"], &record["restarted"], &record["refused"]), (&json!(["default"]), &json!([]), &json!([])));
    r.assert_kept_running(2);
    assert_eq!(*r.asked.lock().unwrap(), [("GET".into(), "providers/rules".into(), true), ("PUT".into(), "providers/rules/cn.mrs".into(), true)]);
    // It cannot parse the new file: the earlier rules stay.
    r.api(providers(&[("cn.mrs", "File")], 503, "proxy 0: invalid mrs"));
    let record = r.update("cn.mrs", &[0x28, 0xb5, 0x2f, 0xfd, 2]);
    assert_eq!(record["refused"], json!([{"key": "default", "error": "proxy 0: invalid mrs", "started_at": 1000}]));
    r.assert_kept_running(3);
    // Geodata is read at the start only.
    let record = r.update("GeoSite.dat", &[0x0a, 1, 2]);
    assert!(r.asked.lock().unwrap().is_empty(), "no request for geodata");
    r.assert_restarted(&record);
}

#[test]
fn mihomo_reloads_every_provider_of_a_native_configuration() {
    let yaml = "proxies: []\nrule-providers:\n  cn sites:\n    type: file\n    behavior: domain\n    format: text\n    path: ./veer-rulesets/cn.list\n  cn2: {type: file, behavior: domain, format: text, path: ./veer-rulesets/cn.list}\nrules:\n  - RULE-SET,cn sites,DIRECT\n  - RULE-SET,cn2,DIRECT\n  - MATCH,DIRECT\n";
    let mut r = Rules::new("mihomo", &["cn.list"], json!({"value": yaml}));
    r.api(providers(&[("cn sites", "File"), ("cn2", "File")], 204, ""));
    let record = r.update("cn.list", b"+.example.cn\n");
    assert_eq!(record["reloaded"], json!(["default"]));
    r.assert_kept_running(2);
    assert_eq!(*r.asked.lock().unwrap().iter().map(|(method, path, _)| format!("{method} {path}")).collect::<Vec<_>>(), ["GET providers/rules", "PUT providers/rules/cn%20sites", "PUT providers/rules/cn2"]);
}

#[test]
fn mihomo_that_cannot_reload_restarts() {
    let config = || links("mihomo", json!([{"file": "cn.mrs", "behavior": "domain", "target": "DIRECT"}]));
    let content = [0x28, 0xb5, 0x2f, 0xfd, 1];
    // Its control API does not answer, does not know the provider, reads it
    // from elsewhere or rejects the request.
    let mut r = Rules::new("mihomo", &["cn.mrs"], config());
    let record = r.update("cn.mrs", &content);
    r.assert_restarted(&record);
    for (list, put) in [(&[] as &[_], 204), (&[("cn.mrs", "HTTP")], 204), (&[("cn.mrs", "File")], 404)] {
        let mut r = Rules::new("mihomo", &["cn.mrs"], config());
        r.api(providers(list, put, ""));
        let record = r.update("cn.mrs", &content);
        r.assert_restarted(&record);
    }
    // No control API at all.
    let mut h = vpn_with("mihomo", json!({"controller": false}), Opts { features: Some(FILE_FEATURES.to_vec()), ..Opts::default() });
    h.fake().adapter("files.list", |_| Ok(json!([{"area": "rulesets", "name": "cn.mrs", "bytes": 10, "sha256": "ab".repeat(32)}])));
    let (served, _, _) = serve_rule_downloads(&h);
    h.act("set_core_config", config());
    h.apply();
    h.act("ruleset_source_save", json!({"name": "cn.mrs", "url": format!("{URL}cn.mrs")}));
    served.lock().unwrap().insert(format!("{URL}cn.mrs"), Ok(json!({"status_code": 200, "body_hex": hex(&content)})));
    h.act("ruleset_update", json!({"name": "cn.mrs"}));
    assert_eq!(h.fake().data("ruleset_sources", "cn.mrs")["restarted"], json!(["default"]));
    assert_eq!(h.fake().calls_to("net.http.request").len(), 1, "only the download");
}

#[test]
fn a_core_that_is_not_running_or_ends_meanwhile_restarts() {
    let config = || links("sing_box", json!([{"file": "ads.srs", "target": "REJECT"}]));
    let mut r = Rules::new("sing_box", &["ads.srs"], config());
    r.api(version("sing-box 1.14.4"));
    r.h.proc_mut("default", |p| p["state"] = json!("backoff"));
    let record = r.update("ads.srs", b"SRS\x01one");
    assert!(r.asked.lock().unwrap().is_empty());
    r.assert_restarted(&record);
    // It ended between the status and the copy: the host started a new one.
    let mut r = Rules::new("sing_box", &["ads.srs"], config());
    let world = r.h.w.clone();
    r.api(move |_, _| {
        world.lock().unwrap().procs.remove("vpn_default");
        Ok(json!({"status_code": 200, "body_text": r#"{"version":"sing-box 1.14.4"}"#}))
    });
    let record = r.update("ads.srs", b"SRS\x01one");
    r.assert_restarted(&record);
    // The host refuses the specification (a file uploaded since the start).
    let mut r = Rules::new("sing_box", &["ads.srs"], config());
    r.api(version("sing-box 1.14.4"));
    r.h.fake().adapter("process.start", |_| Err("process id is already owned by another specification or generation; stop it first".into()));
    let record = r.update("ads.srs", b"SRS\x01one");
    assert_eq!(record["restarted"], json!(["default"]));
    assert!(r.h.proc("default").is_null());
}

// ---------------------------------------------------------- real cores

/// A host that runs the core for real: the process, its work directory,
/// its log and the loopback HTTP requests; `area` holds the rulesets area.
struct RealHost {
    child: Option<std::process::Child>,
    starts: usize,
    dir: std::path::PathBuf,
    /// Downloads by URL.
    served: BTreeMap<String, Vec<u8>>,
}

impl RealHost {
    fn area(&self, name: &str) -> std::path::PathBuf {
        self.dir.join("area").join(name)
    }

    fn work(&self) -> std::path::PathBuf {
        self.dir.join("work")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("core.log")).unwrap_or_default()
    }

    fn info(&self, name: &str) -> Value {
        match std::fs::read(self.area(name)) {
            Ok(body) => json!({"area": "rulesets", "name": name, "bytes": body.len(), "sha256": "ab".repeat(32)}),
            Err(_) => Value::Null,
        }
    }

    fn status(&mut self) -> Value {
        let running = self.child.as_mut().is_some_and(|child| child.try_wait().unwrap().is_none());
        json!({"id": "vpn_default", "state": if running { "running" } else { "stopped" }, "pid": self.child.as_ref().map(std::process::Child::id), "starts": self.starts, "started_at": 1000 * self.starts})
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    /// process.start as the host does it: the files first, each renamed
    /// into place when it changed, then the process unless it runs.
    fn start(&mut self, spec: &Value) -> Value {
        let work = self.work();
        for file in js::array(&spec["files"]) {
            let to = work.join(js::string(&file["name"]));
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            let body = std::fs::read(self.area(js::string(&file["file"]).trim_start_matches("rulesets/"))).unwrap();
            if std::fs::read(&to).ok().as_ref() != Some(&body) {
                let temp = to.with_extension("tmp");
                std::fs::write(&temp, body).unwrap();
                std::fs::rename(temp, to).unwrap();
            }
        }
        if js::text(&self.status()["state"]) != "running" {
            let config = self.dir.join("config.json");
            std::fs::write(&config, js::string(&spec["config"])).unwrap();
            let log = std::fs::File::create(self.dir.join("core.log")).unwrap();
            let args = args_of(spec).into_iter().map(|a| a.replace("{config}", &config.display().to_string()).replace("{work_dir}", &work.display().to_string()));
            self.child = Some(std::process::Command::new(js::string(&spec["command"])).args(args).current_dir(&work).stdin(std::process::Stdio::null()).stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
            self.starts += 1;
        }
        self.status()
    }
}

/// Ends the core and removes its files when the test ends, also by a failed
/// assertion: the fake host's adapters keep the RealHost alive past that.
struct Cleanup(Arc<Mutex<RealHost>>);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let mut host = self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        host.stop();
        let _ = std::fs::remove_dir_all(&host.dir);
    }
}

/// One HTTP/1.0 request to a loopback server: status and body.
fn http(request: &Value) -> std::io::Result<Value> {
    use std::io::{Read as _, Write as _};
    let url = js::string(&request["url"]);
    let (host, path) = url.trim_start_matches("http://").split_once('/').unwrap();
    let mut stream = std::net::TcpStream::connect(host)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(5)))?;
    write!(stream, "{} /{path} HTTP/1.0\r\nHost: {host}\r\nAuthorization: {}\r\nContent-Length: 0\r\n\r\n", js::string(&request["method"]), js::string(&request["headers"]["Authorization"]))?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
    Ok(json!({"status_code": head.split(' ').nth(1).and_then(|s| s.parse::<i64>().ok()), "body_text": body}))
}

/// A SOCKS5 connection through the core to `target`.
fn socks(port: u16, target: std::net::SocketAddrV4) -> std::io::Result<std::net::TcpStream> {
    use std::io::{Read as _, Write as _};
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
    stream.write_all(&[5, 1, 0])?;
    stream.read_exact(&mut [0; 2])?;
    let mut request = vec![5, 1, 0, 1];
    request.extend(target.ip().octets());
    request.extend(target.port().to_be_bytes());
    stream.write_all(&request)?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply)?;
    if reply[1] == 0 { Ok(stream) } else { Err(std::io::Error::other("refused")) }
}

/// Whether what goes in comes back.
fn echoes(stream: &mut std::net::TcpStream) -> bool {
    use std::io::{Read as _, Write as _};
    let mut back = [0; 4];
    stream.write_all(b"ping").is_ok() && stream.read_exact(&mut back).is_ok() && &back == b"ping"
}

/// The real cores (VEER_TEST_MIHOMO, VEER_TEST_SING_BOX) load a changed
/// rule set while they run: new connections follow the new rules, one open
/// from before goes on, the process is the same; content the core cannot
/// read leaves the rules as they were, and the record says so.
#[test]
fn real_cores_load_a_changed_rule_set_and_keep_their_connections() {
    use std::io::{Read as _, Write as _};
    // An echo server on every loopback address.
    let listener = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
    let echo_port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut buf = [0; 64];
                while let Ok(n @ 1..) = stream.read(&mut buf) {
                    if stream.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            });
        }
    });
    let at = |last: u8| std::net::SocketAddrV4::new([127, 0, 0, last].into(), echo_port);
    for (driver, var) in [("mihomo", "VEER_TEST_MIHOMO"), ("sing_box", "VEER_TEST_SING_BOX")] {
        let Ok(binary) = std::env::var(var) else {
            continue;
        };
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (name, native, rules, broken) = if driver == "mihomo" {
            (
                "ads.yaml",
                format!("mixed-port: {port}\nmode: rule\nipv6: false\nproxies: []\nrule-providers:\n  ads list:\n    type: file\n    behavior: ipcidr\n    path: ./veer-rulesets/ads.yaml\nrules:\n  - RULE-SET,ads list,REJECT\n  - MATCH,DIRECT\n"),
                (|net: &str| format!("payload:\n  - '{net}'\n")) as fn(&str) -> String,
                "payload: []",
            )
        } else {
            (
                "ads.json",
                json!({"log": {"level": "warn"}, "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}], "outbounds": [{"type": "direct", "tag": "direct"}],
                    "route": {"rule_set": [{"type": "local", "tag": "ads", "format": "source", "path": "veer-rulesets/ads.json"}], "rules": [{"rule_set": ["ads"], "action": "reject"}], "final": "direct"}})
                .to_string(),
                (|net: &str| json!({"version": 3, "rules": [{"ip_cidr": [net]}]}).to_string()) as fn(&str) -> String,
                r#"{"version": 99, "rules": []}"#,
            )
        };
        let url = format!("{URL}{name}");
        let dir = std::env::temp_dir().join(format!("veer-reload-{}-{driver}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("area")).unwrap();
        std::fs::create_dir_all(dir.join("work")).unwrap();
        let core = dir.join(if driver == "mihomo" { "mihomo" } else { "sing-box" }).display().to_string();
        std::fs::copy(&binary, &core).unwrap();
        let host = Arc::new(Mutex::new(RealHost { child: None, starts: 0, dir, served: BTreeMap::new() }));
        let _cleanup = Cleanup(host.clone());
        std::fs::write(host.lock().unwrap().area(name), rules("192.0.2.0/24")).unwrap();

        let opts = Opts { features: Some(FILE_FEATURES.to_vec()), ..Opts::default() };
        let mut h = vpn_with(driver, json!({"role": "service", "slot": null, "addresses": null, "upstream_interface": null, "core_path": core}), opts);
        h.fake().adapter("net.link.list", |_| Ok(json!([{"name": "eth0", "kind": "device", "up": true, "addresses": ["192.0.2.1/24"]}])));
        let r = host.clone();
        h.fake().adapter("files.list", move |_| Ok(json!([r.lock().unwrap().info(name)])));
        let r = host.clone();
        h.fake().adapter("files.stat", move |args| Ok(r.lock().unwrap().info(&js::string(&args[0]["name"]))));
        let r = host.clone();
        h.fake().adapter("files.read", move |args| Ok(json!({"payload_hex": hex(&std::fs::read(r.lock().unwrap().area(&js::string(&args[0]["name"]))).unwrap())})));
        let r = host.clone();
        h.fake().adapter("files.put", move |args| {
            let r = r.lock().unwrap();
            let name = js::string(&args[0]["name"]);
            std::fs::write(r.area(&name), js::string(&args[0]["text"])).unwrap();
            Ok(r.info(&name))
        });
        let r = host.clone();
        h.fake().adapter("process.start", move |args| Ok(r.lock().unwrap().start(&args[0])));
        let r = host.clone();
        h.fake().adapter("process.status", move |_| Ok(r.lock().unwrap().status()));
        let r = host.clone();
        h.fake().adapter("process.stop", move |_| {
            r.lock().unwrap().stop();
            Ok(Value::Null)
        });
        let r = host.clone();
        h.fake().adapter("process.logs", move |args| {
            // The plugin waits for sing-box only as long as RELOAD_WATCH,
            // which the tests set to nothing.
            let since = args.get(1).map(|o| js::string(&o["since"]).parse::<usize>().unwrap());
            if since.is_some() {
                std::thread::sleep(std::time::Duration::from_millis(1000));
            }
            let log = r.lock().unwrap().log();
            Ok(json!({"stdout": "", "stderr": &log[since.unwrap_or(0)..], "next": log.len().to_string(), "truncated": false}))
        });
        let r = host.clone();
        h.fake().adapter("net.http.request", move |args| {
            if let Some(body) = r.lock().unwrap().served.get(&js::string(&args[0]["url"])) {
                return Ok(json!({"status_code": 200, "body_text": String::from_utf8_lossy(body)}));
            }
            http(&args[0]).map_err(|err| err.to_string())
        });
        h.act("set_core_config", json!({"value": native}));
        assert_eq!(h.apply()["phase"], "applied");
        h.act("ruleset_source_save", json!({"name": name, "url": url, "interval_hours": 24}));

        let said = || format!("{driver}: {}", host.lock().unwrap().log());
        let opens = |last: u8| socks(port, at(last)).is_ok_and(|mut stream| echoes(&mut stream));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !opens(2) {
            assert!(std::time::Instant::now() < deadline, "the core does not carry connections: {}", said());
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let mut held = socks(port, at(2)).unwrap();
        assert!(echoes(&mut held));
        let pid = host.lock().unwrap().status()["pid"].clone();
        let update = |h: &mut Env, body: &str| {
            host.lock().unwrap().served.insert(url.clone(), body.into());
            h.act("ruleset_update", json!({"name": name}));
            h.fake().data("ruleset_sources", name)
        };

        // The address of the open connection is blocked from now on.
        let record = update(&mut h, &rules("127.0.0.2/32"));
        assert_eq!((&record["reloaded"], &record["restarted"], &record["refused"]), (&json!(["default"]), &json!([]), &json!([])), "{}", said());
        assert!(!opens(2) && opens(1), "the new rules do not apply: {}", said());
        assert!(echoes(&mut held), "the open connection ended: {}", said());
        // Unreadable content changes nothing.
        let record = update(&mut h, broken);
        assert_eq!((&record["reloaded"], &record["restarted"], &record["refused"][0]["key"]), (&json!([]), &json!([]), &json!("default")), "{record} {}", said());
        assert!(!js::string(&record["refused"][0]["error"]).is_empty());
        assert!(!opens(2) && opens(1) && echoes(&mut held), "the earlier rules are gone: {}", said());
        // Good content again, and the block ends.
        let record = update(&mut h, &rules("192.0.2.0/24"));
        assert_eq!((&record["reloaded"], &record["refused"]), (&json!(["default"]), &json!([])), "{}", said());
        assert!(opens(2) && echoes(&mut held), "{}", said());
        let mut end = host.lock().unwrap();
        assert_eq!((&end.status()["pid"], end.starts), (&pid, 1), "the core restarted");
        eprintln!("{driver}: rule sets reloaded in the running core");
    }
}
