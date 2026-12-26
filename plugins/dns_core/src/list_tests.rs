//! Subscribed lists against the fake host: a fake HTTP site behind
//! `net.http.request`, a blob store, and the `lists` worker instance run by
//! hand the way the host runs `worker.dispatch` jobs.

use std::collections::VecDeque;

use super::*;
use crate::formats::tests::{bytes, file};
use crate::lists::{hex_decode, hex_encode, STEP_TIMER};

const URL: &str = "http://lists.example/hosts.txt";
const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json");

#[derive(Clone)]
struct File {
    body: Vec<u8>,
    etag: String,
    last_modified: String,
}

impl File {
    fn new(body: Vec<u8>, etag: &str) -> File {
        File { body, etag: etag.into(), last_modified: "Mon, 07 Dec 2026 10:00:00 GMT".into() }
    }
}

/// A web server as `net.http.request` sees it.
#[derive(Default)]
struct Site {
    files: BTreeMap<String, File>,
    redirects: BTreeMap<String, (u64, String)>,
    /// Ranges are served; without, every answer is the whole file.
    ranges: bool,
    /// `If-Range` is honoured; without, a range is served whatever it says.
    if_range: bool,
    encoding: String,
    /// Errors for the next requests, one each.
    errors: VecDeque<String>,
    /// Every request fails: the server is gone.
    down: bool,
    /// Before the request with this number (from 0), `URL` becomes the file.
    change: Option<(usize, File)>,
    requests: Vec<Value>,
}

fn header<'a>(request: &'a Value, name: &str) -> Option<&'a str> {
    request["headers"].as_object()?.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).and_then(|(_, value)| value.as_str())
}

impl Site {
    fn serve(&mut self, request: &Value) -> std::result::Result<Value, String> {
        if let Some((at, _)) = &self.change {
            if *at == self.requests.len() {
                let (_, file) = self.change.take().unwrap();
                self.files.insert(URL.into(), file);
            }
        }
        self.requests.push(request.clone());
        if self.down {
            return Err("dial tcp 192.0.2.80:80: connect: connection refused".into());
        }
        if let Some(error) = self.errors.pop_front() {
            return Err(error);
        }
        let url = js::text(&request["url"]);
        if let Some((status, location)) = self.redirects.get(&url) {
            return Ok(json!({"status_code": status, "headers": {"Location": [location]}, "body_hex": "", "body_text": "", "bytes": 0}));
        }
        let Some(file) = self.files.get(&url) else {
            return Ok(json!({"status_code": 404, "headers": {}, "body_hex": "", "body_text": "", "bytes": 0}));
        };
        let mut headers = json!({"Etag": [file.etag], "Last-Modified": [file.last_modified]});
        if !self.encoding.is_empty() {
            headers["Content-Encoding"] = json!([self.encoding]);
        }
        if header(request, "If-None-Match") == Some(file.etag.as_str()) {
            return Ok(json!({"status_code": 304, "headers": headers, "body_hex": "", "body_text": "", "bytes": 0}));
        }
        let fresh = header(request, "If-Range").is_none_or(|validator| !self.if_range || validator == file.etag || validator == file.last_modified);
        let range = header(request, "Range").filter(|_| self.ranges && fresh).and_then(|range| {
            let (first, last) = range.strip_prefix("bytes=")?.split_once('-')?;
            Some((first.parse::<usize>().ok()?, last.parse::<usize>().ok()?))
        });
        let (status, body) = match range {
            Some((first, _)) if first >= file.body.len() => {
                headers["Content-Range"] = json!([format!("bytes */{}", file.body.len())]);
                (416, &file.body[..0])
            }
            Some((first, last)) => {
                let last = last.min(file.body.len() - 1);
                headers["Content-Range"] = json!([format!("bytes {first}-{last}/{}", file.body.len())]);
                (206, &file.body[first..=last])
            }
            None => (200, &file.body[..]),
        };
        let limit = request["max_response_bytes"].as_u64().unwrap_or(4 << 20) as usize;
        if body.len() > limit {
            return Err(format!("HTTP response body exceeds {limit} bytes"));
        }
        let mut response = json!({"status_code": status, "headers": headers, "body_hex": hex_encode(body), "bytes": body.len()});
        if let Ok(text) = std::str::from_utf8(body) {
            response["body_text"] = json!(text);
        }
        Ok(response)
    }
}

/// The host's blob store.
#[derive(Default)]
struct Blobs {
    blobs: BTreeMap<String, Vec<u8>>,
    uploads: BTreeMap<String, (String, usize, Vec<u8>)>,
    next: u64,
}

impl Blobs {
    fn call(&mut self, method: &str, args: &Value) -> std::result::Result<Value, String> {
        match method {
            "blob.begin" => {
                let key = js::text(&args["key"]);
                assert!(key.len() <= 64 && !key.is_empty(), "{key}");
                self.next += 1;
                let id = format!("u{}", self.next);
                self.uploads.insert(id.clone(), (key, args["expected_bytes"].as_u64().unwrap() as usize, Vec::new()));
                Ok(json!({"upload_id": id}))
            }
            "blob.write" => {
                let upload = self.uploads.get_mut(&js::text(&args["upload_id"])).ok_or("no such upload")?;
                let bytes = hex_decode(args["payload_hex"].as_str().unwrap()).ok_or("bad hex")?;
                assert!(bytes.len() <= 1 << 20, "a write of {} bytes", bytes.len());
                assert_eq!(args["offset"].as_u64().unwrap() as usize, upload.2.len());
                upload.2.extend_from_slice(&bytes);
                Ok(json!({"bytes": bytes.len()}))
            }
            "blob.commit" => {
                let (key, expected, bytes) = self.uploads.remove(&js::text(&args["upload_id"])).ok_or("no such upload")?;
                if bytes.len() != expected {
                    return Err(format!("blob size mismatch: {} != {expected}", bytes.len()));
                }
                self.blobs.insert(key, bytes);
                Ok(json!({"verified": true}))
            }
            "blob.abort" => {
                self.uploads.remove(&js::text(&args["upload_id"]));
                Ok(Value::Null)
            }
            "blob.read" => {
                let Some(blob) = self.blobs.get(&js::text(&args["key"])) else {
                    return Ok(Value::Null);
                };
                let offset = args["offset"].as_u64().unwrap() as usize;
                let max = args["max_bytes"].as_u64().unwrap() as usize;
                assert!(max <= 1 << 20);
                let end = (offset + max).min(blob.len());
                let part = &blob[offset.min(end)..end];
                Ok(json!({"blob": {"key": args["key"], "bytes": blob.len()}, "offset": offset, "payload_hex": hex_encode(part), "bytes": part.len(), "eof": end >= blob.len()}))
            }
            "blob.delete" => Ok(json!({"deleted": self.blobs.remove(&js::text(&args["key"])).is_some()})),
            other => Err(format!("{other} is not modeled")),
        }
    }
}

/// The file area `rulesets` of the host, and the upload it asks about.
#[derive(Default)]
struct Files {
    files: BTreeMap<String, Vec<u8>>,
    upload: Vec<u8>,
    /// Before the read with this number (from 0), the file becomes this one.
    change: Option<(usize, String, Vec<u8>)>,
    reads: usize,
}

fn sha(body: &[u8]) -> String {
    format!("sha-{:016x}", crate::lists::fnv64(body))
}

impl Files {
    fn call(&mut self, method: &str, args: &Value) -> std::result::Result<Value, String> {
        if args["upload"].is_null() {
            assert_eq!(args["area"], "rulesets", "{method}");
        }
        if method == "files.list" {
            return Ok(self.files.iter().map(|(name, body)| json!({"area": "rulesets", "name": name, "bytes": body.len(), "sha256": sha(body)})).collect());
        }
        let name = js::text(&args["name"]);
        let body = if args["upload"].is_null() {
            if let Some((_, name, body)) = self.change.take_if(|(at, ..)| *at == self.reads) {
                self.files.insert(name, body);
            }
            self.reads += 1;
            match self.files.get(&name) {
                Some(body) => body,
                None => return Ok(Value::Null),
            }
        } else {
            assert_eq!(args["upload"], "up-1");
            &self.upload
        };
        let max = args["max_bytes"].as_u64().unwrap() as usize;
        assert!(max <= 1 << 20);
        let offset = (args["offset"].as_u64().unwrap() as usize).min(body.len());
        let end = (offset + max).min(body.len());
        Ok(json!({"file": {"name": name, "sha256": sha(body)}, "size": body.len(), "offset": offset, "bytes": end - offset, "eof": end == body.len(), "payload_hex": hex_encode(&body[offset..end])}))
    }
}

struct Env {
    f: Fixture,
    worker: Harness<DnsCore>,
    site: Arc<Mutex<Site>>,
    blobs: Arc<Mutex<Blobs>>,
    files: Arc<Mutex<Files>>,
    jobs: Arc<Mutex<Vec<Value>>>,
}

/// The fixture running on `lo` with a site and a blob store; nothing
/// subscribed yet.
fn env() -> Env {
    CLOCK_SHIFT.with(|shift| shift.set(0));
    let f = fixture();
    let fake = f.h.fake.clone();
    let site = Arc::new(Mutex::new(Site { ranges: true, if_range: true, ..Site::default() }));
    let blobs = Arc::new(Mutex::new(Blobs::default()));
    let jobs = Arc::new(Mutex::new(Vec::new()));
    let served = site.clone();
    fake.adapter("net.http.request", move |args| served.lock().unwrap().serve(&args[0]));
    for method in ["blob.begin", "blob.write", "blob.commit", "blob.abort", "blob.read", "blob.delete"] {
        let store = blobs.clone();
        fake.adapter(method, move |args| store.lock().unwrap().call(method, &args[0]));
    }
    let files = Arc::new(Mutex::new(Files::default()));
    for method in ["files.list", "files.read"] {
        let area = files.clone();
        fake.adapter(method, move |args| area.lock().unwrap().call(method, &args[0]));
    }
    let queued = jobs.clone();
    fake.adapter("worker.dispatch", move |args| {
        assert_eq!((js::text(&args[0]).as_str(), js::text(&args[1]).as_str()), ("lists", "onListStep"));
        queued.lock().unwrap().push(args[2].clone());
        Ok(json!({"queued": true}))
    });
    fake.adapter("net.link.list", |_| Ok(json!([{"name": "lo", "addresses": ["127.0.0.1/8"]}, {"name": "eth0", "addresses": ["192.0.2.10/24"]}])));
    let worker = Harness::<DnsCore>::load(MANIFEST, fake);
    let mut env = Env { f, worker, site, blobs, files, jobs };
    env.f.running();
    env
}

/// A hosts file of `count` names `h<i>.<zone>`, with comments.
fn hosts_list(count: usize, zone: &str) -> Vec<u8> {
    let mut text = String::from("# a test list\n! made for the tests\n");
    for i in 0..count {
        text.push_str(&format!("0.0.0.0 h{i}.{zone}\n"));
    }
    text.into_bytes()
}

fn shift_clock(ms: u64) {
    CLOCK_SHIFT.with(|shift| shift.set(shift.get() + ms));
}

impl Env {
    fn subscribe(&mut self, key: &str, data: Value) {
        self.f.h.fake.put_record("rules", key, data, true);
        self.f.apply("rules").unwrap();
    }

    fn publish(&self, body: Vec<u8>, etag: &str) {
        self.site.lock().unwrap().files.insert(URL.into(), File::new(body, etag));
    }

    fn state(&self, key: &str) -> Value {
        self.f.h.fake.data("list_state", key)
    }

    fn requests(&self) -> Vec<Value> {
        self.site.lock().unwrap().requests.clone()
    }

    fn ranges(&self) -> Vec<String> {
        self.requests().iter().map(|request| header(request, "Range").unwrap_or("").to_string()).collect()
    }

    fn lists_delay(&self) -> u64 {
        self.f.h.fake.timer(LISTS_TIMER).expect("the list timer is set")["delay_ms"].as_u64().unwrap()
    }

    /// Runs dispatched steps and hands their reports to the main instance
    /// until the download is over; returns how many steps ran.
    fn pump(&mut self) -> usize {
        let mut steps = 0;
        for _ in 0..10_000 {
            let jobs: Vec<Value> = std::mem::take(&mut *self.jobs.lock().unwrap());
            for job in &jobs {
                self.worker.run(MsgKind::Event, crate::lists::STEP_HANDLER, json!({"kind": "worker", "payload": job})).unwrap();
                steps += 1;
            }
            if self.f.h.fake.timer(STEP_TIMER).is_some() {
                self.f.h.fire_timer(STEP_TIMER).unwrap();
            } else if jobs.is_empty() {
                return steps;
            }
        }
        panic!("the download did not end");
    }

    /// Fires the list timer and runs the download it starts.
    fn check(&mut self) -> usize {
        self.f.h.fire_timer(LISTS_TIMER).unwrap();
        self.pump()
    }

    /// Uploads a file the way the host does: the question first, then the
    /// file in place, then the timer the plugin looks for it with.
    fn upload(&mut self, name: &str, body: Vec<u8>) -> Value {
        self.files.lock().unwrap().upload = body.clone();
        let replaces = self.files.lock().unwrap().files.contains_key(name);
        let answer = self.f.h.query("file_verify", json!({"op": "put", "area": "rulesets", "name": name, "bytes": body.len(), "sha256": sha(&body), "upload": "up-1", "replaces": replaces}));
        if answer["accept"] == true {
            self.files.lock().unwrap().files.insert(name.into(), body);
        }
        answer
    }

    fn updating(&mut self) -> Value {
        self.f.h.query("status", json!({}))["updating"].clone()
    }

    fn blob_size(&self, key: &str) -> Option<usize> {
        self.blobs.lock().unwrap().blobs.get(key).map(Vec::len)
    }

    fn blocks(&self, id: u16, name: &str) -> bool {
        self.f.ask(id, name) == ["0.0.0.0"]
    }
}

fn block_list(url: &str) -> Value {
    json!({"name": "Ads", "action": "block", "url": url, "interface": "eth0"})
}

#[test]
fn a_list_is_fetched_in_parts_stored_and_blocks_from_then_on() {
    let mut e = env();
    let mut body = hosts_list(120_000, "ads.example");
    body.extend_from_slice(b"@@||h7.ads.example^\n||tracker.example^\nnot a domain line\n");
    let size = body.len();
    e.publish(body, "\"v1\"");
    e.subscribe("ads", block_list(URL));
    assert_eq!(e.state("ads")["state"], "never");
    assert_eq!(e.lists_delay(), 10, "a list never fetched is fetched at once");

    let steps = e.check();
    let parts = size.div_ceil(1 << 20);
    assert_eq!(steps, parts + 1, "one step per part and one to store the table");
    let expected: Vec<String> = (0..parts).map(|part| format!("bytes={}-{}", part << 20, ((part + 1) << 20) - 1)).collect();
    assert_eq!(e.ranges(), expected);
    let requests = e.requests();
    assert_eq!(header(&requests[0], "If-Range"), None);
    assert_eq!(header(&requests[0], "If-None-Match"), None, "nothing is known yet");
    assert_eq!(header(&requests[1], "If-Range"), Some("\"v1\""));
    assert_eq!(header(&requests[0], "Accept-Encoding"), Some("identity"));
    let first = &requests[0];
    assert_eq!((first["interface"].clone(), first["timeout_ms"].clone(), first["follow_redirects"].clone()), (json!("eth0"), json!(10_000), json!(false)));
    assert_eq!(first["resolvers"], json!(["192.0.2.53:53"]), "the default group's server resolves the list's host");
    assert!(first.get("proxy").is_none());

    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["entries"].clone(), state["exceptions"].clone(), state["skipped"].clone()), (json!("ok"), json!(120_001), json!(1), json!(1)));
    assert_eq!((state["revision"].clone(), state["bytes"].clone(), state["etag"].clone(), state["failures"].clone()), (json!(1), json!(size), json!("\"v1\""), json!(0)));
    assert_eq!(e.blob_size("list-ads"), Some(16 + 8 * 120_002));
    assert!(!e.worker.plugin.fetcher.busy(), "the worker let go of the download");
    let day = 24 * 3_600_000;
    assert!((day - 5_000..=day).contains(&e.lists_delay()), "the next check is a day away: {}", e.lists_delay());

    assert!(e.blocks(1, "h5.ads.example"));
    assert!(e.blocks(2, "h119999.ads.example"));
    assert!(e.blocks(3, "deep.tracker.example"));
    let found = e.f.h.query("lookup", json!({"name": "h42.ads.example"}));
    assert_eq!((found["source"].clone(), found["rule"].clone()), (json!("blocked"), json!("ads")));
    let reply = e.f.h.query("status", json!({}));
    assert_eq!(reply["lists"]["ads"]["entries"], 120_001);
    assert_eq!(reply["stats"]["rules"][0]["hits"], 4);
    assert_eq!(reply["status"]["rules"], 1);

    // Asked again, the unchanged list costs one request and no write.
    e.f.h.fake.clear_calls();
    shift_clock(1_000);
    e.f.h.action("refresh_lists", json!({})).unwrap();
    assert_eq!(e.lists_delay(), 10);
    e.check();
    let last = e.requests().pop().unwrap();
    assert_eq!(header(&last, "If-None-Match"), Some("\"v1\""));
    assert_eq!(e.requests().len(), parts + 1);
    assert!(e.f.h.fake.calls_to("blob.begin").is_empty());
    let again = e.state("ads");
    assert_eq!((again["revision"].clone(), again["state"].clone()), (json!(1), json!("ok")));
    assert!(again["checked_at"].as_u64() > state["checked_at"].as_u64());
    assert!(e.blocks(4, "h5.ads.example"));
}

#[test]
fn a_server_without_ranges_sends_the_whole_list_and_failures_back_off_keeping_the_old_table() {
    let mut e = env();
    e.site.lock().unwrap().ranges = false;
    e.publish(hosts_list(20_000, "ads.example"), "\"small\"");
    e.subscribe("ads", block_list(URL));
    e.check();
    assert_eq!(e.requests().len(), 1);
    assert_eq!(e.state("ads")["entries"], 20_000);
    assert!(e.blocks(1, "h19999.ads.example"));

    // More than the host takes in one answer, and no ranges.
    e.publish(hosts_list(200_000, "ads.example"), "\"big\"");
    e.f.h.action("refresh_lists", json!({"key": "ads"})).unwrap();
    e.check();
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["failures"].clone(), state["revision"].clone()), (json!("error"), json!(1), json!(1)));
    assert_eq!(state["error"], "the list is larger than 4 MiB and the server does not support ranged downloads");
    assert_eq!(state["next_at"].as_u64().unwrap() - state["checked_at"].as_u64().unwrap(), 300_000);
    assert_eq!(state["entries"], 20_000, "the old table's numbers stay");
    assert!(e.blocks(2, "h19999.ads.example"), "the old table stays");
    assert!((299_000..=300_000).contains(&e.lists_delay()));

    shift_clock(300_001);
    e.check();
    assert_eq!(e.state("ads")["failures"], 2);
    assert!((599_000..=600_000).contains(&e.lists_delay()), "the wait doubles: {}", e.lists_delay());

    e.site.lock().unwrap().ranges = true;
    shift_clock(600_001);
    e.check();
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["failures"].clone(), state["revision"].clone(), state["entries"].clone()), (json!("ok"), json!(0), json!(2), json!(200_000)));
    assert_eq!(state["error"], "");
    assert!(e.blocks(3, "h199999.ads.example"));
}

#[test]
fn a_list_that_changes_during_the_download_is_fetched_again_from_the_start() {
    // The server answers If-Range with the whole new file.
    let mut e = env();
    e.publish(hosts_list(60_000, "one.example"), "\"a\"");
    e.site.lock().unwrap().change = Some((1, File::new(hosts_list(70_000, "two.example"), "\"b\"")));
    e.subscribe("ads", block_list(URL));
    e.check();
    assert_eq!(e.ranges().len(), 2);
    let state = e.state("ads");
    assert_eq!((state["entries"].clone(), state["etag"].clone(), state["state"].clone()), (json!(70_000), json!("\"b\""), json!("ok")));
    assert!(e.blocks(1, "h69999.two.example"));

    // This one ignores If-Range: a part of the new file says so by its ETag.
    let mut e = env();
    e.site.lock().unwrap().if_range = false;
    e.publish(hosts_list(60_000, "one.example"), "\"a\"");
    e.site.lock().unwrap().change = Some((1, File::new(hosts_list(70_000, "two.example"), "\"b\"")));
    e.subscribe("ads", block_list(URL));
    e.check();
    let ranges = e.ranges();
    assert_eq!(ranges[..3], ["bytes=0-1048575", "bytes=1048576-2097151", "bytes=0-1048575"]);
    let state = e.state("ads");
    assert_eq!((state["entries"].clone(), state["etag"].clone()), (json!(70_000), json!("\"b\"")));

    // A file that keeps changing is given up after one new start.
    let mut e = env();
    e.site.lock().unwrap().if_range = false;
    e.publish(hosts_list(60_000, "one.example"), "\"a\"");
    e.site.lock().unwrap().change = Some((1, File::new(hosts_list(70_000, "two.example"), "\"b\"")));
    e.subscribe("ads", block_list(URL));
    e.f.h.fire_timer(LISTS_TIMER).unwrap();
    let mut rounds = 0;
    while e.f.h.fake.timer(STEP_TIMER).is_some() || !e.jobs.lock().unwrap().is_empty() {
        let changes = e.requests().len();
        if e.site.lock().unwrap().change.is_none() {
            e.site.lock().unwrap().change = Some((changes + 1, File::new(hosts_list(10 + rounds, "three.example"), &format!("\"c{rounds}\""))));
        }
        let jobs: Vec<Value> = std::mem::take(&mut *e.jobs.lock().unwrap());
        for job in &jobs {
            e.worker.run(MsgKind::Event, crate::lists::STEP_HANDLER, json!({"kind": "worker", "payload": job})).unwrap();
        }
        if e.f.h.fake.timer(STEP_TIMER).is_some() {
            e.f.h.fire_timer(STEP_TIMER).unwrap();
        }
        rounds += 1;
        assert!(rounds < 50);
    }
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["error"].clone()), (json!("error"), json!("the list changed again while it was being downloaded")));
}

#[test]
fn redirects_are_followed_across_hosts_up_to_five() {
    let mut e = env();
    {
        let mut site = e.site.lock().unwrap();
        site.redirects.insert(URL.into(), (302, "/moved/list.txt".into()));
        site.redirects.insert("http://lists.example/moved/list.txt".into(), (301, "https://cdn.example/lists/final.txt".into()));
        site.files.insert("https://cdn.example/lists/final.txt".into(), File::new(hosts_list(10, "ads.example"), "\"r\""));
    }
    e.subscribe("ads", block_list(URL));
    e.check();
    let urls: Vec<Value> = e.requests().iter().map(|request| request["url"].clone()).collect();
    assert_eq!(urls, [json!(URL), json!("http://lists.example/moved/list.txt"), json!("https://cdn.example/lists/final.txt")]);
    assert_eq!(e.state("ads")["entries"], 10);

    let mut e = env();
    {
        let mut site = e.site.lock().unwrap();
        for hop in 0..6 {
            let from = if hop == 0 { URL.to_string() } else { format!("http://lists.example/{hop}") };
            site.redirects.insert(from, (307, format!("http://lists.example/{}", hop + 1)));
        }
    }
    e.subscribe("ads", block_list(URL));
    e.check();
    assert_eq!(e.requests().len(), 6);
    assert_eq!(e.state("ads")["error"], "more than 5 redirects");
}

#[test]
fn a_timeout_halves_the_part_and_three_in_one_place_end_the_download() {
    let mut e = env();
    let body = hosts_list(20_000, "ads.example");
    let size = body.len();
    e.publish(body, "\"t\"");
    let timeout = "Get \"http://lists.example/hosts.txt\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)";
    e.site.lock().unwrap().errors.extend([timeout.to_string(), timeout.to_string()]);
    e.subscribe("ads", block_list(URL));
    e.check();
    let ranges = e.ranges();
    assert_eq!(ranges[..4], ["bytes=0-1048575", "bytes=0-524287", "bytes=0-262143", "bytes=262144-524287"]);
    assert_eq!(e.state("ads")["state"], "ok");
    assert_eq!(e.state("ads")["bytes"], size);

    let mut e = env();
    e.publish(hosts_list(10, "ads.example"), "\"t\"");
    e.site.lock().unwrap().errors.extend(std::iter::repeat_n(timeout.to_string(), 3));
    e.subscribe("ads", block_list(URL));
    e.check();
    assert_eq!(e.ranges(), ["bytes=0-1048575", "bytes=0-524287", "bytes=0-262143"]);
    let error = js::text(&e.state("ads")["error"]);
    assert!(error.starts_with("timed out 3 times at byte 0"), "{error}");

    // Other errors end it at once.
    let mut e = env();
    e.site.lock().unwrap().down = true;
    e.subscribe("ads", block_list(URL));
    e.check();
    assert_eq!(e.requests().len(), 1);
    assert_eq!(e.state("ads")["error"], "dial tcp 192.0.2.80:80: connect: connection refused");
}

#[test]
fn compressed_answers_and_http_errors_are_reported() {
    let mut e = env();
    e.publish(hosts_list(10, "ads.example"), "\"z\"");
    e.site.lock().unwrap().encoding = "gzip".into();
    e.subscribe("ads", block_list(URL));
    e.check();
    assert_eq!(e.state("ads")["error"], "the server sent the list compressed (gzip), which is not supported");

    let mut e = env();
    e.subscribe("ads", block_list("http://lists.example/missing.txt"));
    e.check();
    assert_eq!(e.state("ads")["error"], "HTTP 404");
    assert!(e.blob_size("list-ads").is_none());
}

#[test]
fn a_page_that_is_not_a_list_keeps_the_table_of_the_last_good_fetch() {
    let mut e = env();
    e.publish(hosts_list(10, "ads.example"), "\"v1\"");
    e.subscribe("ads", block_list(URL));
    e.check();
    assert_eq!(e.state("ads")["entries"], 10);
    assert!(e.blocks(1, "h3.ads.example"));

    // The address now answers with a page instead of the list.
    e.publish(b"<!DOCTYPE html>\n<html><body>\n<h1>Sign in to continue</h1>\n</body></html>\n".to_vec(), "\"page\"");
    e.f.h.action("refresh_lists", json!({})).unwrap();
    e.check();
    let state = e.state("ads");
    assert_eq!(state["state"], "error");
    assert!(js::text(&state["error"]).starts_with("no domain names were found in the list"), "{state}");
    assert_eq!((state["entries"].clone(), state["revision"].clone()), (json!(10), json!(1)));
    assert!(e.blocks(2, "h3.ads.example"), "the old table still blocks");
}

#[test]
fn after_a_restart_the_table_comes_from_the_blob_without_the_network() {
    let mut e = env();
    e.publish(hosts_list(5_000, "ads.example"), "\"s\"");
    e.subscribe("ads", block_list(URL));
    e.check();
    assert!(e.blocks(1, "h4999.ads.example"));

    e.f.h.deactivate().unwrap();
    assert!(e.f.h.fake.timer(LISTS_TIMER).is_none());
    e.site.lock().unwrap().down = true;
    let requests = e.requests().len();
    e.f.h = Harness::load(MANIFEST, e.f.h.fake.clone());
    e.f.h.reconcile().unwrap();
    assert_eq!(e.f.status()["state"], "running", "{}", e.f.status());
    assert!(e.blocks(2, "h4999.ads.example"));
    assert_eq!(e.requests().len(), requests, "nothing was fetched");
    assert!(e.lists_delay() > 23 * 3_600_000, "the next check keeps its time");
}

/// A step over the host's time limit ends the worker, and the service with
/// it: a list that does so must not be read again at every start.
#[test]
fn a_list_that_ended_the_worker_waits_like_a_failed_one() {
    let mut e = env();
    e.publish(hosts_list(5, "ads.example"), "\"k\"");
    e.subscribe("ads", block_list(URL));
    e.f.h.fake.put_record("rules", "own", json!({"action": "block", "file": "own.txt"}), true);
    e.upload("own.txt", b"a.example\n".to_vec());
    // The last step of the list that is due now never reports: the plugin
    // starts anew meanwhile.
    let killed = |e: &mut Env| {
        e.f.h.fire_timer(LISTS_TIMER).unwrap();
        loop {
            let job = e.jobs.lock().unwrap().remove(0);
            if e.f.h.fake.records("list_state").iter().any(|record| !record["data"]["reading"].is_null()) {
                break;
            }
            e.worker.run(MsgKind::Event, crate::lists::STEP_HANDLER, json!({"kind": "worker", "payload": job})).unwrap();
            e.f.h.fire_timer(STEP_TIMER).unwrap();
        }
        e.f.h.fake.clear_timers();
        e.f.h = Harness::load(MANIFEST, e.f.h.fake.clone());
        e.f.h.reconcile().unwrap();
    };
    for failures in 1..=2 {
        killed(&mut e);
        killed(&mut e);
        for key in ["ads", "own"] {
            let state = e.state(key);
            assert_eq!((&state["state"], &state["failures"], &state["reading"]), (&json!("error"), &json!(failures), &Value::Null), "{key}: {state}");
            assert_eq!(state["error"], "the plugin was stopped while it read the list");
        }
        let wait = crate::lists::retry_delay_ms(failures);
        assert!((wait - 1000..=wait).contains(&e.lists_delay()), "{}", e.lists_delay());
        shift_clock(wait + 1);
        if failures == 1 {
            // The file is not read again on its own.
            e.f.h.action("refresh_lists", json!({"key": "own"})).unwrap();
        }
    }
    assert_eq!(e.check(), 2);
    let state = e.state("ads");
    assert_eq!((&state["state"], &state["failures"], &state["error"], &state["entries"]), (&json!("ok"), &json!(0), &json!(""), &json!(5)));
    assert_eq!((&state["reading"], &state["stopped"]), (&Value::Null, &Value::Null));
}

#[test]
fn what_a_server_says_does_not_keep_a_check_from_being_recorded() {
    let mut e = env();
    // Too long to be kept: fetched whole each time.
    let etag = |length: usize| format!("\"{}\"", "e".repeat(length));
    e.publish(hosts_list(5, "ads.example"), &etag(5_000));
    e.subscribe("ads", block_list(URL));
    e.check();
    let state = e.state("ads");
    assert_eq!((&state["state"], &state["entries"], &state["etag"]), (&json!("ok"), &json!(5), &json!("")));
    assert_eq!(state["last_modified"], "Mon, 07 Dec 2026 10:00:00 GMT");
    e.publish(hosts_list(5, "ads.example"), &etag(500));
    e.f.h.action("refresh_lists", json!({"key": "ads"})).unwrap();
    e.check();
    assert_eq!(e.state("ads")["etag"], json!(etag(500)));

    // An address that is none, of characters that take six bytes each.
    e.site.lock().unwrap().redirects.insert(URL.into(), (302, format!("ftp://{}", "<".repeat(20_000))));
    e.f.h.action("refresh_lists", json!({"key": "ads"})).unwrap();
    e.check();
    let state = e.state("ads");
    assert_eq!((&state["state"], &state["failures"], &state["revision"]), (&json!("error"), &json!(1), &json!(2)));
    let error = state["error"].as_str().unwrap();
    assert!(error.starts_with("a redirect to \"ftp://<<<") && error.len() < 300, "{error}");
    assert!((299_000..=300_000).contains(&e.lists_delay()));
}

#[test]
fn a_server_that_sends_a_few_bytes_at_a_time_does_not_hold_up_the_other_lists() {
    let mut e = env();
    let body = hosts_list(200_000, "ads.example");
    // A part of 16 bytes every ten seconds.
    let (fake, sent) = (e.f.h.fake.clone(), Arc::new(Mutex::new(0usize)));
    let count = sent.clone();
    let (size, slow) = (Arc::new(Mutex::new(16)), body.clone());
    let part = size.clone();
    e.f.h.fake.adapter("net.http.request", move |_| {
        fake.advance_ms(10_000);
        let mut sent = count.lock().unwrap();
        let first = *sent;
        *sent = (first + *part.lock().unwrap()).min(slow.len());
        let headers = json!({"Content-Range": [format!("bytes {first}-{}/{}", *sent - 1, slow.len())]});
        Ok(json!({"status_code": 206, "headers": headers, "body_hex": hex_encode(&slow[first..*sent]), "bytes": *sent - first}))
    });
    e.subscribe("ads", block_list(URL));
    e.check();
    let state = e.state("ads");
    assert_eq!((&state["state"], &state["failures"]), (&json!("error"), &json!(1)));
    let error = state["error"].as_str().unwrap();
    assert!(error.starts_with("the server is too slow: ") && error.ends_with(" bytes in 10 minutes"), "{error}");
    // Slow, but as fast as the smallest part has to be: more than ten
    // minutes, and a list in the end.
    assert!(body.len() / crate::lists::MIN_CHUNK as usize * 10 > 600);
    (*sent.lock().unwrap(), *size.lock().unwrap()) = (0, crate::lists::MIN_CHUNK as usize);
    shift_clock(300_001);
    e.check();
    assert_eq!((e.state("ads")["state"].clone(), e.state("ads")["entries"].clone()), (json!("ok"), json!(200_000)));
}

#[test]
fn a_damaged_blob_is_named_and_fetched_again() {
    let mut e = env();
    e.publish(hosts_list(5_000, "ads.example"), "\"s\"");
    e.subscribe("ads", block_list(URL));
    e.check();
    e.f.h.deactivate().unwrap();
    e.blobs.lock().unwrap().blobs.get_mut("list-ads").unwrap()[100] ^= 1;

    e.f.h = Harness::load(MANIFEST, e.f.h.fake.clone());
    e.f.h.reconcile().unwrap();
    let problems = e.f.status()["problems"].clone();
    assert_eq!(problems, json!(["rule set ads: the stored list could not be read (the stored list is damaged); it is fetched again"]));
    assert_eq!(e.lists_delay(), 10);
    e.check();
    let last = e.requests().pop().unwrap();
    assert_eq!(header(&last, "If-None-Match"), None, "the table is not here, so it is fetched whole");
    assert_eq!(e.state("ads")["revision"], 2);
    assert_eq!(e.f.status()["problems"], json!([]));
    assert!(e.blocks(1, "h4999.ads.example"));
}

#[test]
fn a_new_address_starts_over_and_a_dropped_subscription_leaves_nothing_behind() {
    let mut e = env();
    e.publish(hosts_list(100, "ads.example"), "\"s\"");
    e.subscribe("ads", block_list(URL));
    e.check();
    assert!(e.blob_size("list-ads").is_some());

    e.subscribe("ads", block_list("http://lists.example/other.txt"));
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["revision"].clone()), (json!("never"), json!(0)));
    assert_eq!(state["url_hash"], crate::lists::url_hash("http://lists.example/other.txt", ""));
    assert!(e.blob_size("list-ads").is_none());
    assert!(e.f.h.plugin.lists.is_empty());
    assert_eq!(e.lists_delay(), 10);

    // A disabled rule set keeps its state but is not checked.
    e.f.h.fake.put_record("rules", "ads", block_list(URL), false);
    e.f.apply("rules").unwrap();
    assert!(e.f.h.fake.timer(LISTS_TIMER).is_none());
    assert!(e.f.h.fake.record("list_state", "ads").is_some());

    e.f.h.fake.delete_record("rules", "ads");
    e.f.apply("rules").unwrap();
    assert!(e.f.h.fake.record("list_state", "ads").is_none());
    assert_eq!(e.f.h.query("status", json!({}))["lists"], json!({}));
}

#[test]
fn a_download_that_stops_answering_is_given_up_and_its_late_report_ignored() {
    let mut e = env();
    e.publish(hosts_list(100, "ads.example"), "\"s\"");
    e.subscribe("ads", block_list(URL));
    e.f.h.fire_timer(LISTS_TIMER).unwrap();
    assert_eq!(e.jobs.lock().unwrap().len(), 1);
    assert_eq!(e.lists_delay(), 60_000, "the watchdog");

    // Another check while one runs waits for it.
    e.f.h.action("refresh_lists", json!({})).unwrap();
    assert_eq!(e.lists_delay(), 60_000);

    shift_clock(60_001);
    e.f.h.fire_timer(LISTS_TIMER).unwrap();
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["error"].clone()), (json!("error"), json!("the download stopped answering")));

    let jobs: Vec<Value> = std::mem::take(&mut *e.jobs.lock().unwrap());
    e.worker.run(MsgKind::Event, crate::lists::STEP_HANDLER, json!({"kind": "worker", "payload": jobs[0]})).unwrap();
    e.f.h.fire_timer(STEP_TIMER).unwrap();
    assert!(e.jobs.lock().unwrap().is_empty(), "the late step was not continued");
    assert_eq!(e.state("ads")["state"], "error");

    // A step for a download the worker no longer has fails it.
    e.f.h.fake.remove_timer(LISTS_TIMER);
    e.f.h.action("refresh_lists", json!({})).unwrap();
    e.f.h.fire_timer(LISTS_TIMER).unwrap();
    let job = e.jobs.lock().unwrap().pop().unwrap();
    e.worker = Harness::load(MANIFEST, e.f.h.fake.clone());
    e.worker.run(MsgKind::Event, crate::lists::STEP_HANDLER, json!({"kind": "worker", "payload": {"job": job["job"]}})).unwrap();
    e.f.h.fire_timer(STEP_TIMER).unwrap();
    assert_eq!(e.state("ads")["error"], "the download was interrupted");

    e.f.h.deactivate().unwrap();
    assert!(e.f.h.fake.timers().is_empty());
}

#[test]
fn the_download_interface_is_picked_by_route_when_none_is_named() {
    let mut e = env();
    e.f.h.fake.put_record("upstreams", "default", json!({"servers": ["127.0.0.1:5353"]}), true);
    e.f.apply("upstreams").unwrap();
    let url = "http://127.0.0.1:8080/list.txt";
    e.site.lock().unwrap().files.insert(url.into(), File::new(hosts_list(10, "ads.example"), "\"i\""));
    e.subscribe("ads", json!({"action": "block", "url": url}));
    e.check();
    let request = &e.requests()[0];
    assert_eq!(request["interface"], "lo");
    assert!(request.get("resolvers").is_none(), "an address needs no resolver");
    assert_eq!(e.state("ads")["state"], "ok");

    // A default group with an interface lends it.
    e.f.h.fake.put_record("upstreams", "default", json!({"servers": ["127.0.0.1:5353"], "interface": "eth0"}), true);
    e.f.apply("upstreams").unwrap();
    e.f.h.action("refresh_lists", json!({"key": "ads"})).unwrap();
    e.check();
    assert_eq!(e.requests().pop().unwrap()["interface"], "eth0");
}

#[test]
fn refreshing_names_what_cannot_be_refreshed() {
    let mut e = env();
    e.subscribe("local", json!({"action": "block", "domains": ["ads.example"]}));
    assert_eq!(e.f.h.action("refresh_lists", json!({"key": "local"})).unwrap_err().to_string(), "rule set local has no list to update");
    e.f.h.action("refresh_lists", json!({})).unwrap();
    let settings = json!({"enabled": false, "listen_interfaces": ["lo"], "port": e.f.port});
    e.f.write("settings", settings).unwrap();
    assert_eq!(e.f.h.action("refresh_lists", json!({})).unwrap_err().to_string(), "the DNS service is not enabled");
}

#[test]
fn rule_sets_with_broken_references_are_named_and_left_out() {
    let mut e = env();
    e.f.h.fake.put_record("upstreams", "empty", json!({"servers": []}), true);
    e.f.apply("upstreams").unwrap();
    e.subscribe("ads", json!({"action": "block", "domains": ["ads.example"]}));
    e.subscribe("corp", json!({"action": "forward", "upstream": "office", "domains": ["corp.example"]}));
    e.subscribe("lab", json!({"action": "forward", "upstream": "empty", "domains": ["lab.example"]}));
    let status = e.f.status();
    assert_eq!(status["state"], "degraded");
    assert_eq!(
        status["problems"],
        json!(["rule set corp: upstream group office does not exist, so it is not used", "rule set lab: upstream group empty has no servers, so it is not used"])
    );
    assert_eq!(status["rules"], 1);
    assert_eq!(status["groups"].as_array().unwrap().len(), 2);
    assert!(e.blocks(1, "x.ads.example"));
    assert!(e.f.h.fake.timer(LISTS_TIMER).is_none(), "no subscription, no timer");

    // Blocked names answer NXDOMAIN once the settings say so.
    let settings = json!({"enabled": true, "listen_interfaces": ["lo"], "port": e.f.port, "block_response": "nxdomain"});
    e.f.write("settings", settings).unwrap();
    assert_eq!(e.f.status()["block_response"], "nxdomain");
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
    client.send_to(&query(9, "ads.example", TYPE_A, None), e.f.address()).unwrap();
    let mut buffer = [0u8; 1500];
    let (size, _) = client.recv_from(&mut buffer).unwrap();
    assert_eq!(parse_response(&buffer[..size]).unwrap().rcode(), crate::wire::RCODE_NXDOMAIN);
}

#[test]
fn rule_sets_of_other_projects_block_and_forward_like_any_list() {
    let mut e = env();
    e.publish(file("mixed.srs"), "\"srs\"");
    let corp = "https://rules.example/corp.mrs";
    e.site.lock().unwrap().files.insert(corp.into(), File::new(file("plain.mrs"), "\"mrs\""));
    e.f.h.fake.put_record("upstreams", "office", json!({"servers": ["192.0.2.54"]}), true);
    e.f.apply("upstreams").unwrap();
    e.subscribe("corp", json!({"action": "forward", "upstream": "office", "url": corp, "interface": "eth0"}));
    e.check();
    e.subscribe("ads", block_list(URL));
    e.check();

    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["format"].clone(), state["entries"].clone(), state["skipped"].clone()), (json!("ok"), json!("srs"), json!(4), json!(11)), "{state}");
    assert!(e.blocks(1, "a.cn"));
    assert!(e.blocks(2, "deep.b.cn"));
    let found = e.f.h.query("lookup", json!({"name": "www.c.cn"}));
    assert_eq!((found["source"].clone(), found["rule"].clone()), (json!("blocked"), json!("ads")));
    let state = e.state("corp");
    assert_eq!((state["format"].clone(), state["entries"].clone()), (json!("mrs"), json!(5)));
    assert_eq!(e.blob_size("list-corp"), Some(16 + 8 * 5));
    let lists = e.f.h.query("status", json!({}))["lists"].clone();
    assert_eq!((lists["ads"]["format"].clone(), lists["corp"]["format"].clone()), (json!("srs"), json!("mrs")));

    // A damaged file leaves the table as it is.
    let mut damaged = file("v2.srs");
    damaged.truncate(40);
    e.publish(damaged, "\"cut\"");
    e.f.h.action("refresh_lists", json!({"key": "ads"})).unwrap();
    e.check();
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["error"].clone(), state["format"].clone(), state["revision"].clone()), (json!("error"), json!("the rule set ends early"), json!("srs"), json!(1)));
    assert!(e.blocks(3, "a.cn"));
}

#[test]
fn a_geosite_file_is_read_for_its_categories_and_no_further() {
    let category = |name: &str, domains: &str, padding: usize| {
        let domains = domains.split_whitespace().flat_map(|name| bytes(0x12, &[vec![0x08, 2], bytes(0x12, name.as_bytes())].concat()));
        bytes(0x0a, &[bytes(0x0a, name.as_bytes()), domains.collect(), bytes(0x1a, &vec![0; padding])].concat())
    };
    let mut e = env();
    let body = [category("ADS", "ads.example", 2 << 20), category("CN", "one.example two.example", 100), category("GOOGLE", "three.example", 5 << 20)].concat();
    e.publish(body, "\"dat\"");
    let data = |category: &str| {
        let mut data = block_list(URL);
        data["category"] = json!(category);
        data
    };
    e.subscribe("ads", data("cn"));
    assert_eq!(e.check(), 4, "three parts and the table");
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["format"].clone(), state["entries"].clone(), state["bytes"].clone()), (json!("ok"), json!("geosite"), json!(2), json!(3 << 20)), "{state}");
    assert!(e.blocks(1, "www.two.example"));

    // Another category is another list: fetched whole, without the validators.
    e.subscribe("ads", data("ads, Google"));
    assert_eq!(e.state("ads")["state"], "never");
    let before = e.requests().len();
    e.check();
    assert_eq!(header(&e.requests()[before], "If-None-Match"), None);
    let state = e.state("ads");
    assert_eq!((state["entries"].clone(), state["bytes"].clone()), (json!(2), json!(3 << 20)), "what follows the last domain is no use either");
    assert!(e.blocks(2, "three.example"));
    assert!(e.f.h.query("lookup", json!({"name": "ads.example"}))["source"] == "blocked");

    for (category, error) in [
        ("", "the geosite file has many categories: say which to use, such as cn or geolocation-!cn"),
        ("cn,nowhere", "the geosite file has no category \"nowhere\""),
    ] {
        e.subscribe("ads", data(category));
        e.check();
        assert_eq!(e.state("ads")["error"], error);
    }
}

#[test]
fn a_file_over_the_limit_of_its_format_ends_after_the_first_part() {
    for (start, size, error) in [(&b"SRS\x02"[..], (8 << 20) + 1, "the list is larger than 8 MiB"), (b"a.example\n", (64 << 20) + 1, "the list is larger than 64 MiB")] {
        let mut e = env();
        let mut body = vec![b'\n'; size];
        body[..start.len()].copy_from_slice(start);
        e.publish(body, "\"big\"");
        e.subscribe("ads", block_list(URL));
        e.check();
        assert_eq!(e.state("ads")["error"], error);
        assert_eq!(e.requests().len(), 1);
    }
}

#[test]
fn a_list_read_by_an_earlier_version_serves_on_and_is_fetched_whole_at_its_next_check() {
    let mut e = env();
    e.publish(hosts_list(100, "ads.example"), "\"s\"");
    e.subscribe("ads", block_list(URL));
    e.check();
    // The record as 0.3 wrote it.
    e.f.h.deactivate().unwrap();
    let mut state = e.state("ads");
    for field in ["format", "reader"] {
        state.as_object_mut().unwrap().remove(field);
    }
    e.f.h.fake.put_record("list_state", "ads", state, true);
    e.f.h = Harness::load(MANIFEST, e.f.h.fake.clone());
    e.f.h.reconcile().unwrap();
    assert!(e.blocks(1, "h42.ads.example"));
    assert!(e.lists_delay() > 23 * 3_600_000, "no check of its own");

    for validator in [None, Some("\"s\"")] {
        shift_clock(24 * 3_600_000 + 1);
        e.check();
        assert_eq!(header(&e.requests().pop().unwrap(), "If-None-Match"), validator);
        let state = e.state("ads");
        assert_eq!((state["format"].clone(), state["reader"].clone(), state["revision"].clone()), (json!("text"), json!(crate::lists::READER), json!(2)));
    }
}

#[test]
fn the_status_says_which_list_is_being_read_and_how_far_it_is() {
    let mut e = env();
    let body = hosts_list(120_000, "ads.example");
    let size = body.len() as u64;
    e.publish(body, "\"p\"");
    e.subscribe("ads", block_list(URL));
    e.subscribe("more", block_list("http://lists.example/missing.txt"));
    assert_eq!(e.updating(), json!({"ads": {"state": "waiting"}, "more": {"state": "waiting"}}));

    e.f.h.fire_timer(LISTS_TIMER).unwrap();
    assert_eq!(e.updating()["ads"], json!({"state": "running", "bytes": 0, "total": 0}));
    assert_eq!(e.updating()["more"], json!({"state": "waiting"}));
    let job = e.jobs.lock().unwrap().pop().unwrap();
    e.worker.run(MsgKind::Event, crate::lists::STEP_HANDLER, json!({"kind": "worker", "payload": job})).unwrap();
    e.f.h.fire_timer(STEP_TIMER).unwrap();
    assert_eq!(e.updating()["ads"], json!({"state": "running", "bytes": 1 << 20, "total": size}));

    e.pump();
    assert_eq!(e.updating(), json!({"more": {"state": "waiting"}}));
    e.check();
    assert_eq!(e.updating(), json!({}), "a failed check waits for its retry, not for its turn");
    e.f.h.action("refresh_lists", json!({"key": "ads"})).unwrap();
    assert_eq!(e.updating(), json!({"ads": {"state": "waiting"}}));
    e.check();
    assert_eq!(e.updating(), json!({}));
}

#[test]
fn a_list_is_fetched_through_the_proxy_its_rule_set_names() {
    let mut e = env();
    let with = |proxy: Value| {
        let mut data = json!({"name": "Ads", "action": "block", "url": URL});
        for (field, value) in proxy.as_object().unwrap() {
            data[field] = value.clone();
        }
        data
    };
    e.publish(hosts_list(5, "ads.example"), "\"p\"");

    // A host that does not know the field would fetch the list directly.
    e.subscribe("ads", with(json!({"proxy": "socks5://127.0.0.1:1080"})));
    e.check();
    assert_eq!(e.state("ads")["error"], "this version of Veer cannot fetch lists through a proxy");
    assert!(e.requests().is_empty());

    // With one that does: over lo, though the rule set names another
    // interface, because the proxy is this host.
    e.f.h.fake.set_available_features(&["control.http_proxy.v1"]);
    e.f.h.action("refresh_lists", json!({})).unwrap();
    e.check();
    assert_eq!(e.state("ads")["state"], "ok");
    let request = e.requests().pop().unwrap();
    assert_eq!((request["proxy"].clone(), request["interface"].clone()), (json!("socks5://127.0.0.1:1080"), json!("lo")));
    assert!(request.get("resolvers").is_none() && request.get("proxy_username").is_none(), "the proxy looks the name up: {request}");
    e.subscribe("ads", with(json!({"proxy": "SOCKS5://localhost:1080/", "interface": "eth0"})));
    e.f.h.action("refresh_lists", json!({})).unwrap();
    e.check();
    let request = e.requests().pop().unwrap();
    assert_eq!((request["proxy"].clone(), request["interface"].clone()), (json!("socks5://127.0.0.1:1080"), json!("lo")));

    // A proxy with a name goes out like a list without one.
    e.subscribe("ads", with(json!({"proxy": "http://proxy.lan:3128", "proxy_username": "veer", "proxy_password": "pass word", "interface": "eth0"})));
    e.f.h.action("refresh_lists", json!({})).unwrap();
    e.check();
    let request = e.requests().pop().unwrap();
    assert_eq!((request["proxy"].clone(), request["interface"].clone()), (json!("http://proxy.lan:3128"), json!("eth0")));
    assert_eq!((request["proxy_username"].clone(), request["proxy_password"].clone()), (json!("veer"), json!("pass word")));
    assert_eq!(request["resolvers"], json!(["192.0.2.53:53"]));
    assert!(!format!("{:?}", crate::config::rules_from_records(&e.f.h.fake.records("rules")).unwrap()[0].proxy).contains("pass"));

    // What an HTTP proxy itself answers.
    e.site.lock().unwrap().redirects.insert(URL.into(), (407, String::new()));
    e.f.h.action("refresh_lists", json!({})).unwrap();
    e.check();
    assert_eq!(e.state("ads")["error"], "the proxy refused the user name or password (HTTP 407)");

    for (proxy, problem) in [
        (json!({"proxy": "https://proxy.lan:3128"}), "is not http://host:port or socks5://host:port"),
        (json!({"proxy": "http://proxy.lan"}), "is not http://host:port or socks5://host:port"),
        (json!({"proxy": "http://me:secret@proxy.lan:1"}), "is not http://host:port or socks5://host:port"),
        (json!({"proxy": "socks5://proxy.lan:1080", "proxy_password": "x"}), "a proxy password needs a user name"),
    ] {
        e.f.h.fake.put_record("rules", "ads", with(proxy.clone()), true);
        let error = e.f.apply("rules").unwrap_err().to_string();
        assert!(error.contains(problem), "{proxy}: {error}");
    }
}

#[test]
fn a_failed_list_does_not_wait_when_it_is_fetched_another_way() {
    let mut e = env();
    e.site.lock().unwrap().down = true;
    e.publish(hosts_list(5, "ads.example"), "\"w\"");
    e.subscribe("ads", block_list(URL));
    e.check();
    assert_eq!(e.state("ads")["failures"], 1);
    assert!(e.lists_delay() > 60_000, "the retry");
    e.f.apply("rules").unwrap();
    assert!(e.lists_delay() > 60_000, "nothing changed");

    e.site.lock().unwrap().down = false;
    let mut data = block_list(URL);
    data["interface"] = json!("wg0");
    e.subscribe("ads", data);
    assert_eq!(e.lists_delay(), 10);
    e.check();
    assert_eq!((e.state("ads")["state"].clone(), e.requests().pop().unwrap()["interface"].clone()), (json!("ok"), json!("wg0")));
}

#[test]
fn a_list_over_a_vpn_exit_asks_servers_that_are_reachable_there() {
    let mut e = env();
    let plans = json!([
        {"key": "tokyo", "enabled": true, "data": {"egress_id": 64000, "out_interface": "veer-vpn-a", "remark": "VPN tokyo"}},
        {"key": "old", "enabled": false, "data": {"egress_id": 64001, "out_interface": "veer-vpn-b"}},
    ]);
    e.f.h.fake.adapter("plugins.resources.list", move |args| {
        assert_eq!(args, &[json!("vpn_core"), json!("egress_target_plans")][..]);
        Ok(plans.clone())
    });
    e.publish(hosts_list(5, "ads.example"), "\"x\"");
    let over = |interface: &str| json!({"action": "block", "url": URL, "interface": interface});
    e.subscribe("ads", over("veer-vpn-a"));
    e.check();
    assert_eq!(e.requests().pop().unwrap()["resolvers"], json!(["1.1.1.1:53", "8.8.8.8:53", "192.0.2.53:53"]));

    // The servers of a group bound to the interface come first.
    e.f.h.fake.put_record("upstreams", "abroad", json!({"servers": ["9.9.9.9", "149.112.112.112", "1.1.1.1"], "interface": "veer-vpn-a"}), true);
    e.f.apply("upstreams").unwrap();
    e.f.h.action("refresh_lists", json!({})).unwrap();
    e.check();
    assert_eq!(e.requests().pop().unwrap()["resolvers"], json!(["9.9.9.9:53", "149.112.112.112:53", "1.1.1.1:53", "8.8.8.8:53"]));
    e.subscribe("ads", over("veer-vpn-b"));
    e.f.h.action("refresh_lists", json!({})).unwrap();
    e.check();
    assert_eq!(e.requests().pop().unwrap()["resolvers"], json!(["192.0.2.53:53"]), "that exit is not up");

    // What the page offers: with an address, up first, exits last.
    let links = json!([
        {"name": "lo", "up": true, "addresses": ["127.0.0.1/8"]},
        {"name": "veer-vpn-a", "up": true, "addresses": ["10.9.0.2/32"]},
        {"name": "wan2", "up": false, "addresses": ["198.51.100.4/24"]},
        {"name": "br-lan", "up": true, "addresses": ["192.0.2.1/24", "fe80::1/64", "2001:db8::1/64"]},
        {"name": "tap100i0", "up": true, "addresses": ["fe80::2/64"]},
        {"name": "eth1", "up": true},
    ]);
    e.f.h.fake.adapter("net.link.list", move |_| Ok(links.clone()));
    assert_eq!(
        e.f.h.query("interfaces", json!({}))["interfaces"],
        json!([
            {"name": "br-lan", "up": true, "addresses": ["192.0.2.1", "2001:db8::1"], "exit": null},
            {"name": "wan2", "up": false, "addresses": ["198.51.100.4"], "exit": null},
            {"name": "veer-vpn-a", "up": true, "addresses": ["10.9.0.2"], "exit": "tokyo"},
        ])
    );
    // Without vpn_core there are no exits.
    e.f.h.fake.adapter("plugins.resources.list", |_| Err("plugin vpn_core is not installed".into()));
    assert_eq!(e.f.h.query("interfaces", json!({}))["interfaces"][1]["exit"], Value::Null);
}

#[test]
fn an_uploaded_file_is_read_once_and_again_when_it_is_replaced() {
    let mut e = env();
    let body = hosts_list(120_000, "ads.example");
    let parts = body.len().div_ceil(1 << 20);
    assert_eq!(e.upload("ads.txt", body.clone()), json!({"accept": true}));
    assert!(e.f.h.fake.timer(FILES_TIMER).is_none(), "nobody reads it yet");
    let list = json!({"name": "Ads", "action": "block", "file": "ads.txt"});
    e.subscribe("ads", list.clone());
    assert_eq!(e.lists_delay(), 10);
    assert_eq!(e.check(), parts + 1, "one step per part and one to store the table");
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["entries"].clone(), state["etag"].clone(), state["next_at"].clone()), (json!("ok"), json!(120_000), json!(sha(&body)), json!(0)));
    assert!(e.blocks(1, "h5.ads.example"));
    assert!(e.requests().is_empty());
    assert!(e.f.h.fake.timer(LISTS_TIMER).is_none(), "a file has no news to look for");

    // Nothing to do after other changes, or when every list is checked.
    e.f.apply("rules").unwrap();
    assert!(e.f.h.fake.timer(LISTS_TIMER).is_none());
    assert_eq!(e.f.h.action("refresh_lists", json!({})).map(|_| e.updating()).unwrap(), json!({}));

    // Replaced: the old table serves until the new one is there.
    assert_eq!(e.upload("ads.txt", hosts_list(10, "new.example")), json!({"accept": true}));
    e.f.h.fire_timer(FILES_TIMER).unwrap();
    assert!(e.f.h.fake.timer(FILES_TIMER).is_none());
    assert!(e.blocks(2, "h5.ads.example"));
    e.check();
    assert!(e.blocks(3, "h5.new.example"));
    assert_eq!((e.state("ads")["revision"].clone(), e.state("ads")["entries"].clone()), (json!(2), json!(10)));

    // Read again on request.
    e.f.h.action("refresh_lists", json!({"key": "ads"})).unwrap();
    e.check();
    assert_eq!((e.state("ads")["revision"].clone(), e.state("ads")["state"].clone()), (json!(3), json!("ok")));

    // After a restart the table is there without the file being read.
    let reads = e.files.lock().unwrap().reads;
    e.f.h.deactivate().unwrap();
    e.f.h = Harness::load(MANIFEST, e.f.h.fake.clone());
    e.f.h.reconcile().unwrap();
    assert!(e.blocks(5, "h5.new.example"));
    assert!(e.f.h.fake.timer(LISTS_TIMER).is_none());
    assert_eq!(e.files.lock().unwrap().reads, reads);

    // A URL and a file at once are one too many.
    let mut both = list;
    both["url"] = json!(URL);
    e.f.h.fake.put_record("rules", "ads", both, true);
    assert_eq!(e.f.apply("rules").unwrap_err().to_string(), "rule set ads: its list is either fetched from a URL or read from a file, not both");
}

#[test]
fn a_file_replaced_while_it_is_read_is_read_from_the_start() {
    let mut e = env();
    e.upload("ads.txt", hosts_list(120_000, "old.example"));
    let new = hosts_list(90_000, "new.example");
    e.files.lock().unwrap().change = Some((1, "ads.txt".into(), new.clone()));
    e.subscribe("ads", json!({"action": "block", "file": "ads.txt"}));
    e.check();
    let state = e.state("ads");
    assert_eq!((state["entries"].clone(), state["etag"].clone(), state["bytes"].clone()), (json!(90_000), json!(sha(&new)), json!(new.len())));
    assert!(e.blocks(1, "h1.new.example"));
}

#[test]
fn a_file_that_is_not_there_or_no_list_is_named_and_not_read_again() {
    let mut e = env();
    e.subscribe("geo", json!({"action": "block", "file": "geosite.dat", "category": "cn"}));
    e.check();
    assert_eq!(e.state("geo")["error"], "the file geosite.dat is not there; upload it again");
    assert!(e.f.h.fake.timer(LISTS_TIMER).is_none(), "no retry until something changes");

    // It arrives later.
    assert_eq!(e.upload("geosite.dat", file("geosite.dat")), json!({"accept": true}));
    e.f.h.fire_timer(FILES_TIMER).unwrap();
    e.check();
    assert_eq!((e.state("geo")["state"].clone(), e.state("geo")["format"].clone()), (json!("ok"), json!("geosite")));

    // Broken behind its start: the table of the last good file stays.
    let revision = e.state("geo")["revision"].clone();
    assert_eq!(e.upload("geosite.dat", b"no line of this names a domain\n".to_vec()), json!({"accept": true}));
    e.f.h.fire_timer(FILES_TIMER).unwrap();
    e.check();
    let state = e.state("geo");
    assert_eq!((state["state"].clone(), state["revision"].clone()), (json!("error"), revision), "{state}");
    assert!(e.f.h.fake.timer(LISTS_TIMER).is_none());

    // The area cannot be listed: the table stays and nothing is fetched.
    e.f.h.fake.adapter("files.list", |_| Err("the file store is busy".into()));
    e.f.apply("rules").unwrap();
    assert_eq!(e.state("geo")["state"], "error");
}

#[test]
fn files_are_looked_at_before_they_are_kept_or_deleted() {
    let mut e = env();
    for (body, problem) in [
        (Vec::new(), "the file is empty"),
        (b"<!DOCTYPE html><html><body>404</body></html>".to_vec(), "the file is a web page, not a list"),
        (b"PK\x03\x04rest of an archive".to_vec(), "the file is in no format that is known here"),
    ] {
        assert_eq!(e.upload("x.txt", body), json!({"accept": false, "error": problem}));
    }
    for name in ["mixed.srs", "plain.mrs", "geosite.dat"] {
        assert_eq!(e.upload(name, file(name)), json!({"accept": true}), "{name}");
    }
    let mut ask = |op: Value| e.f.h.query("file_verify", op);
    e.files.lock().unwrap().upload = file("plain.mrs");
    let large = ask(json!({"op": "put", "area": "rulesets", "name": "a.mrs", "bytes": 9 << 20, "sha256": "x", "upload": "up-1"}));
    assert_eq!(large, json!({"accept": false, "error": "the list is larger than 8 MiB"}));

    let delete = || json!({"op": "delete", "area": "rulesets", "name": "mixed.srs", "bytes": 1, "sha256": "x"});
    assert_eq!(ask(delete()), json!({"accept": true}));
    e.subscribe("ads", json!({"name": "Ads", "action": "block", "file": "mixed.srs"}));
    assert_eq!(e.f.h.query("file_verify", delete()), json!({"accept": false, "error": "in use by rule set Ads"}));

    // An upload that never arrives is not looked for for ever.
    let put = json!({"op": "put", "area": "rulesets", "name": "mixed.srs", "bytes": 10, "sha256": "never", "upload": "up-1"});
    assert_eq!(e.f.h.query("file_verify", put), json!({"accept": true}));
    let mut looks = 0;
    while e.f.h.fake.timer(FILES_TIMER).is_some() {
        e.f.h.fire_timer(FILES_TIMER).unwrap();
        looks += 1;
    }
    assert_eq!(looks, FILE_LOOKS);
}

/// The address goes to another one and back while the server is asked
/// whether the list changed: what it had is gone by the time it says no.
#[test]
fn an_unchanged_list_that_is_gone_meanwhile_is_fetched_again() {
    let mut e = env();
    e.publish(hosts_list(100, "ads.example"), "\"s\"");
    e.subscribe("ads", block_list(URL));
    e.check();
    assert!(e.blocks(1, "h0.ads.example"));
    shift_clock(25 * 3_600_000);
    e.f.h.fire_timer(LISTS_TIMER).unwrap();
    assert!(js::truthy(&e.jobs.lock().unwrap()[0]["etag"]), "it asks whether the list changed");
    e.subscribe("ads", block_list("http://lists.example/other.txt"));
    e.subscribe("ads", block_list(URL));
    e.pump();
    assert_eq!((e.state("ads")["state"].clone(), e.state("ads")["revision"].clone()), (json!("never"), json!(0)));
    assert_eq!(e.lists_delay(), 10, "there is no list to keep");
    e.check();
    assert_eq!((e.state("ads")["state"].clone(), e.state("ads")["revision"].clone()), (json!("ok"), json!(1)));
    assert!(e.blocks(2, "h0.ads.example"));
}

/// A server that says "not changed" without having been asked.
#[test]
fn an_unchanged_answer_without_a_stored_list_is_a_failure() {
    let mut e = env();
    e.f.h.fake.adapter("net.http.request", |_| Ok(json!({"status_code": 304, "headers": {}, "body_hex": "", "bytes": 0, "body_text": ""})));
    e.subscribe("ads", block_list(URL));
    e.check();
    let state = e.state("ads");
    assert_eq!((state["state"].clone(), state["failures"].clone()), (json!("error"), json!(1)), "{state}");
    assert!((299_000..=300_000).contains(&e.lists_delay()), "tried again like any failure: {}", e.lists_delay());
}
