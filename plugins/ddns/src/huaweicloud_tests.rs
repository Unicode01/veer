//! Huawei Cloud DNS against a server that checks and answers like the API.

use std::sync::{Arc, Mutex};

use veer_plugin::{js, json, MsgKind, Value};

use crate::config::{Credentials, Provider};
use crate::crypto::percent_encode;
use crate::huaweicloud::sign_authorization;
use crate::tests::TestEnv;
use crate::{SYNC_WORK_HANDLER, WORK_DONE_TIMER};

const AK: &str = "HUAWEI-AK-1";
const SK: &str = "huawei-secret-key-1";

/// The vectors of Huawei's Go SDK (core/auth/signer/signer_test.go), and
/// requests of this plugin signed by an independent implementation.
#[test]
fn signatures_match_the_official_sdk() {
    let sign = |method, path, query, body, date| sign_authorization("AccessKey", "SecretKey", method, path, query, body, date);
    let header = |signature: &str| format!("SDK-HMAC-SHA256 Access=AccessKey, SignedHeaders=x-sdk-date, Signature={signature}");
    let sdk_date = "20060102T150405Z";
    assert_eq!(sign("GET", "/path", "limit=1", "", sdk_date), header("5a2ce64c865e0e6046321c6f3d5a77ba8413eeaf355c3166c03d58d02ac79624"));
    // The SDK's JSON encoder ends the body in a newline.
    assert_eq!(sign("POST", "/path", "key=value", "{\"Name\":\"test\",\"Id\":1}\n", sdk_date), header("cecc2af119b18ab70b4d094c0750f3b42c02f254903179a0fc2cc72fc9db4f59"));

    let list = ("/v2/zones/2c9eb155587194ec01587224c9f90149/recordsets", "limit=100&name=%2A.example.com&offset=0&type=AAAA");
    assert_eq!(sign("GET", list.0, list.1, "", "20261222T080910Z"), header("0ca5e4d0beefbf36cc769f2fe0a131a74b0638df26c17ce88822106df94b121a"));
    let body = r#"{"name":"www.example.com.","records":["2001:db8::1"],"ttl":300,"type":"AAAA"}"#;
    assert_eq!(sign("PUT", "/v2/zones/z1/recordsets/r1", "", body, "20261222T080910Z"), header("35cc3fa84540169d745daea697ab266ce16f620fc2ef151c447575417e904d76"));
}

fn decode(text: &str) -> String {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        if *first == b'%' {
            out.push(u8::from_str_radix(std::str::from_utf8(&tail[..2]).unwrap(), 16).unwrap());
            rest = &tail[2..];
        } else {
            out.push(*first);
            rest = tail;
        }
    }
    String::from_utf8(out).unwrap()
}

#[derive(Default)]
struct Cloud {
    /// `(id, name)`
    zones: Vec<(String, String)>,
    /// As the API lists them, with `zone_id`.
    record_sets: Vec<Value>,
    /// `METHOD path`, without the query.
    calls: Vec<String>,
}

impl Cloud {
    fn zone(mut self, id: &str, name: &str) -> Self {
        self.zones.push((id.into(), name.into()));
        self
    }

    fn record_set(mut self, zone: &str, id: &str, name: &str, kind: &str, ttl: u32, records: &[&str]) -> Self {
        self.record_sets.push(json!({"id": id, "zone_id": zone, "name": name, "type": kind, "ttl": ttl, "records": records, "status": "ACTIVE", "default": false}));
        self
    }

    fn answer(&mut self, base: &str, req: &Value) -> Value {
        let (method, url) = (req["method"].as_str().unwrap(), req["url"].as_str().unwrap());
        let body = req["body_text"].as_str().unwrap_or("");
        let target = url.strip_prefix(base).unwrap_or_else(|| panic!("{url} is not on {base}"));
        let (path, raw_query) = target.split_once('?').unwrap_or((target, ""));
        self.calls.push(format!("{method} {path}"));

        // The gateway signs what arrived, with the parameters sorted by name.
        let mut query: Vec<(String, String)> =
            raw_query.split('&').filter(|pair| !pair.is_empty()).map(|pair| pair.split_once('=').unwrap()).map(|(name, value)| (decode(name), decode(value))).collect();
        query.sort();
        let canonical = query.iter().map(|(name, value)| format!("{}={}", percent_encode(name), percent_encode(value))).collect::<Vec<_>>().join("&");
        let date = req["headers"]["X-Sdk-Date"].as_str().unwrap();
        let clock = |age_ms: u64| js::iso_time(js::now_ms() - age_ms).replace(['-', ':'], "")[..15].to_string();
        assert!(date.len() == 16 && date.ends_with('Z') && (clock(60_000)..=clock(0)).contains(&date[..15].to_string()), "{date} at {}", clock(0));
        if req["headers"]["Authorization"] != sign_authorization(AK, SK, method, path, &canonical, body, date) {
            return reply(401, json!({"error_msg": "Incorrect IAM authentication information: Unauthorized", "error_code": "APIGW.0301", "request_id": "r"}));
        }
        assert_eq!(req["headers"].get("Content-Type").and_then(Value::as_str), (!body.is_empty()).then_some("application/json"));

        let param = |wanted: &str| query.iter().find(|(name, _)| name == wanted).map(|(_, value)| value.as_str()).unwrap_or_default();
        let page = |key: &str, entries: Vec<Value>| {
            let total = entries.len();
            let entries: Vec<Value> = entries.into_iter().skip(param("offset").parse().unwrap()).take(param("limit").parse().unwrap()).collect();
            reply(200, json!({key: entries, "links": {}, "metadata": {"total_count": total}}))
        };
        let parts: Vec<&str> = path.trim_start_matches("/v2/zones").split('/').skip(1).collect();
        match (method, parts.as_slice()) {
            ("GET", []) => {
                assert_eq!(param("type"), "public");
                let zones = self.zones.iter().filter(|(_, name)| name.contains(param("name")));
                page("zones", zones.map(|(id, name)| json!({"id": id, "name": name, "zone_type": "public", "status": "ACTIVE"})).collect())
            }
            (_, [zone, "recordsets", ..]) if !self.zones.iter().any(|(id, _)| id == zone) => reply(404, json!({"code": "DNS.0302", "message": "This zone does not exist."})),
            ("GET", [zone, "recordsets"]) => {
                let hit = |set: &&Value| set["zone_id"] == *zone && set["type"] == param("type") && set["name"].as_str().unwrap().contains(param("name"));
                page("recordsets", self.record_sets.iter().filter(hit).cloned().collect())
            }
            ("POST", [zone, "recordsets"]) => {
                let mut set: Value = serde_json::from_str(body).unwrap();
                assert!(set["name"].as_str().unwrap().ends_with('.'), "{set}");
                set["id"] = json!(format!("new-{}", self.record_sets.len()));
                set["zone_id"] = json!(zone);
                self.record_sets.push(set.clone());
                reply(202, set)
            }
            ("PUT", [zone, "recordsets", id]) => {
                let change: Value = serde_json::from_str(body).unwrap();
                let Some(set) = self.record_sets.iter_mut().find(|set| set["id"] == *id && set["zone_id"] == *zone) else {
                    return reply(404, json!({"code": "DNS.0313", "message": "This record set does not exist."}));
                };
                for (field, value) in change.as_object().unwrap() {
                    set[field.as_str()] = value.clone();
                }
                reply(202, set.clone())
            }
            _ => panic!("unexpected request: {method} {path}"),
        }
    }
}

fn reply(status: i64, body: Value) -> Value {
    json!({"status_code": status, "body_text": body.to_string()})
}

const BASE: &str = "https://dns.myhuaweicloud.com";

fn serve(env: &TestEnv, cloud: Cloud) -> Arc<Mutex<Cloud>> {
    let cloud = Arc::new(Mutex::new(cloud));
    let server = cloud.clone();
    env.set_http(move |req| Ok(server.lock().unwrap().answer(BASE, req)));
    cloud
}

/// A profile over eth0, which has both addresses.
fn profile(domain: &str, record: &str, ip_version: &str) -> Value {
    json!({
        "name": "Huawei",
        "provider": "huaweicloud",
        "domain": domain,
        "record": record,
        "source_mode": "interface",
        "interface": "eth0",
        "ip_version": ip_version,
        "ttl": 300,
        "interval_seconds": 0
    })
}

fn env() -> TestEnv {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24", "2606:4700::9/64"], true);
    env
}

fn credentials(key: &str) -> Value {
    json!({"key": key, "huawei_access_key": AK, "huawei_secret_key": SK})
}

/// Runs one update of a profile and returns its status.
fn update(env: &TestEnv, profile: Value) -> Value {
    let mut h = env.harness();
    env.fake.put_record("profiles", "hw", profile, true);
    h.action("set_credentials", credentials("hw")).unwrap();
    env.fake.data("status", "hw")
}

#[test]
fn both_families_are_created_updated_and_left_alone() {
    let env = env();
    let cloud = serve(
        &env,
        Cloud::default().zone("z1", "example.com.").record_set("z1", "a1", "home.example.com.", "A", 300, &["9.9.9.1"]).record_set("z1", "a2", "my-home.example.com.", "A", 300, &["9.9.9.2"]),
    );
    let calls = || std::mem::take(&mut cloud.lock().unwrap().calls);
    let mut h = env.harness();
    env.fake.put_record("profiles", "hw", profile("example.com", "home", "both"), true);
    h.reconcile().unwrap();
    assert_eq!(env.fake.data("status", "hw")["state"], "waiting_credentials");
    assert!(calls().is_empty());

    // A test of the profile says what an update would do, and does nothing.
    env.secrets_set("cred_hw", credentials("hw"));
    let test = h.query("test_profile", json!({"key": "hw"}));
    let messages: Vec<&str> = test["records"].as_array().unwrap().iter().map(|record| record["message"].as_str().unwrap()).collect();
    assert!(messages[0].contains("would update") && messages[1].contains("would create"), "{messages:?}");
    assert!(calls().iter().all(|call| call.starts_with("GET ")));

    h.action("set_credentials", credentials("hw")).unwrap();
    let status = env.fake.data("status", "hw");
    assert_eq!((&status["state"], &status["last_ipv4"], &status["last_ipv6"]), (&json!("synced"), &json!("9.9.9.9"), &json!("2606:4700::9")), "{status}");
    assert_eq!(
        calls(),
        ["GET /v2/zones", "GET /v2/zones/z1/recordsets", "PUT /v2/zones/z1/recordsets/a1", "GET /v2/zones", "GET /v2/zones/z1/recordsets", "POST /v2/zones/z1/recordsets"]
    );
    {
        let cloud = cloud.lock().unwrap();
        let sets: Vec<Value> = cloud.record_sets.iter().map(|set| json!([set["name"], set["type"], set["ttl"], set["records"]])).collect();
        assert_eq!(
            sets,
            [
                json!(["home.example.com.", "A", 300, ["9.9.9.9"]]),
                json!(["my-home.example.com.", "A", 300, ["9.9.9.2"]]),
                json!(["home.example.com.", "AAAA", 300, ["2606:4700::9"]]),
            ]
        );
    }
    // Neither key is where the page or another plugin can read it.
    let seen = format!("{}{}", status, h.query("status", json!({})));
    assert!(!seen.contains(SK) && !seen.contains(AK), "{seen}");

    // The service may write the address out in full.
    cloud.lock().unwrap().record_sets[2]["records"] = json!(["2606:4700:0:0:0:0:0:9"]);
    h.action("trigger_update", json!({"key": "hw", "force": true})).unwrap();
    assert_eq!(env.fake.data("status", "hw")["state"], "unchanged");
    assert!(calls().iter().all(|call| call.starts_with("GET ")));

    // Another TTL or a second address in the set is put right.
    cloud.lock().unwrap().record_sets[0]["ttl"] = json!(600);
    cloud.lock().unwrap().record_sets[2]["records"] = json!(["2606:4700::9", "2606:4700::8"]);
    let test = h.query("test_profile", json!({"key": "hw"}));
    assert_eq!(test["ok"], true, "{test}");
    assert_eq!(test["credential_summary"]["has_huawei_key"], true);
    assert_eq!(test["records"][1]["remote_ip"], "2606:4700::9, 2606:4700::8");
    assert!(calls().iter().all(|call| call.starts_with("GET ")), "a test writes nothing");
    h.action("trigger_update", json!({"key": "hw", "force": true})).unwrap();
    assert_eq!(env.fake.data("status", "hw")["state"], "synced");
    let cloud = cloud.lock().unwrap();
    assert_eq!((&cloud.record_sets[0]["ttl"], &cloud.record_sets[2]["records"]), (&json!(300), &json!(["2606:4700::9"])));
}

#[test]
fn the_closest_zone_holds_the_record() {
    // The name filter also finds zones that only contain the name.
    let zones = || {
        Cloud::default()
            .zone("other", "notexample.com.")
            .zone("suffix", "example.com.cn.")
            .zone("parent", "example.com.")
            .zone("closest", "lab.example.com.")
            .zone("sibling", "xlab.example.com.")
    };
    for (domain, record, zone, name) in [
        ("example.com", "@", "parent", "example.com."),
        ("example.com", "nas.home", "parent", "nas.home.example.com."),
        ("nas.example.com", "", "parent", "nas.example.com."),
        ("nas.lab.example.com", "", "closest", "nas.lab.example.com."),
        ("lab.example.com", "", "closest", "lab.example.com."),
        ("example.com", "nas.lab", "closest", "nas.lab.example.com."),
        ("example.com", "*", "parent", "*.example.com."),
        ("example.com.cn", "www", "suffix", "www.example.com.cn."),
    ] {
        let env = env();
        let cloud = serve(&env, zones());
        let status = update(&env, profile(domain, record, "ipv4"));
        assert_eq!(status["state"], "synced", "{domain} {record}: {status}");
        let cloud = cloud.lock().unwrap();
        assert_eq!(cloud.record_sets.len(), 1);
        assert_eq!((&cloud.record_sets[0]["zone_id"], &cloud.record_sets[0]["name"]), (&json!(zone), &json!(name)), "{domain} {record}");
    }

    let env = env();
    serve(&env, zones());
    let status = update(&env, profile("ample.com", "www", "ipv4"));
    assert_eq!((&status["state"], &status["last_error"]), (&json!("error"), &json!("ipv4: huaweicloud zone not found for 'www.ample.com'")));
}

#[test]
fn a_given_zone_and_api_address_are_used_as_they_are() {
    let env = env();
    let cloud = Arc::new(Mutex::new(Cloud::default().zone("z9", "example.com.")));
    let server = cloud.clone();
    // A proxy in front of the API: the path before /v2 is its own.
    env.set_http(move |req| Ok(server.lock().unwrap().answer("https://proxy.example.net/huawei", req)));
    let mut data = profile("example.com", "home", "ipv6");
    data["zone_id"] = json!("z9");
    data["api_base"] = json!("https://proxy.example.net/huawei/");
    assert_eq!(update(&env, data)["state"], "synced");
    assert_eq!(cloud.lock().unwrap().calls, ["GET /v2/zones/z9/recordsets", "POST /v2/zones/z9/recordsets"]);
}

#[test]
fn a_record_set_is_found_on_a_later_page() {
    let env = env();
    let mut cloud = Cloud::default().zone("z1", "example.com.");
    for i in 0..230 {
        cloud = cloud.record_set("z1", &format!("s{i}"), &format!("host-{i}.example.com."), "A", 300, &["9.9.9.1"]);
    }
    // The apex: every name of the zone contains it.
    let cloud = serve(&env, cloud.record_set("z1", "apex", "example.com.", "A", 300, &["9.9.9.1"]));
    assert_eq!(update(&env, profile("example.com", "@", "ipv4"))["state"], "synced");
    let cloud = cloud.lock().unwrap();
    assert_eq!(cloud.calls.last().unwrap(), "PUT /v2/zones/z1/recordsets/apex");
    assert_eq!(cloud.calls.iter().filter(|call| *call == "GET /v2/zones/z1/recordsets").count(), 3);
}

#[test]
fn errors_say_what_the_service_answered() {
    // One set per resolution line: the update must not pick one.
    let env1 = env();
    let cloud = serve(&env1, Cloud::default().zone("z1", "example.com.").record_set("z1", "a", "example.com.", "A", 300, &["9.9.9.1"]).record_set("z1", "b", "example.com.", "A", 300, &["9.9.9.2"]));
    let status = update(&env1, profile("example.com", "@", "ipv4"));
    assert_eq!(status["last_error"], "ipv4: huaweicloud has 2 record sets for example.com (A); keep only one for DDNS to update");
    assert!(cloud.lock().unwrap().calls.iter().all(|call| call.starts_with("GET ")));

    let answers = [
        (
            401,
            r#"{"error_msg":"Incorrect IAM authentication information: Unauthorized","error_code":"APIGW.0301","request_id":"r"}"#,
            "(HTTP 401): APIGW.0301: Incorrect IAM authentication information: Unauthorized (check the access key, the secret key and the system clock)",
        ),
        (403, r#"{"code":"DNS.1802","message":"Policy doesn't allow dns:zone:list to be performed."}"#, "(HTTP 403): DNS.1802: Policy doesn't allow dns:zone:list to be performed."),
        (502, "<html>bad gateway</html>", "(HTTP 502)"),
        (302, "", "(HTTP 302)"),
        (500, r#"{"code":"DNS.0021","message":"saw huawei-secret-key-1"}"#, "(HTTP 500): DNS.0021: saw [redacted]"),
    ];
    for (code, body, message) in answers {
        let env = env();
        env.set_http(move |_| Ok(json!({"status_code": code, "body_text": body})));
        let status = update(&env, profile("example.com", "@", "ipv4"));
        assert_eq!(status["last_error"], format!("ipv4: huaweicloud lookup zone failed {message}"));
        assert_eq!((&status["state"], &status["consecutive_failures"]), (&json!("error"), &json!(1)));
    }

    // A key that may read but not write.
    let env2 = env();
    let cloud = Arc::new(Mutex::new(Cloud::default().zone("z1", "example.com.").record_set("z1", "a", "example.com.", "A", 300, &["9.9.9.1"])));
    let server = cloud.clone();
    env2.set_http(move |req| match req["method"].as_str() {
        Some("GET") => Ok(server.lock().unwrap().answer(BASE, req)),
        _ => Ok(reply(403, json!({"code": "DNS.1802", "message": "Policy doesn't allow it."}))),
    });
    let status = update(&env2, profile("example.com", "@", "both"));
    assert_eq!(
        status["last_error"],
        "ipv4: huaweicloud update record failed (HTTP 403): DNS.1802: Policy doesn't allow it.; ipv6: huaweicloud create record failed (HTTP 403): DNS.1802: Policy doesn't allow it."
    );
    assert_eq!((&status["last_ipv4"], &status["last_ipv6"]), (&json!(""), &json!("")));

    // An answer that is no list is not an empty one: nothing is created.
    for (body, message) in [("<html>login</html>", "invalid JSON (HTTP 200)"), ("{}", "no 'zones' in the answer (HTTP 200)")] {
        let env = env();
        env.set_http(move |_| Ok(json!({"status_code": 200, "body_text": body})));
        let status = update(&env, profile("example.com", "@", "ipv4"));
        assert!(status["last_error"].as_str().unwrap().starts_with(&format!("ipv4: huaweicloud lookup zone: {message}")), "{status}");
        assert_eq!(env.http_requests.lock().unwrap().len(), 1);
    }
}

#[test]
fn a_profile_moved_here_needs_its_own_key() {
    let half = Credentials { huawei_access_key: AK.into(), ..Default::default() };
    assert!(half.validate_for_save(Provider::Huaweicloud).is_err());
    let aliyun = Credentials { access_key_id: "LTAI".into(), access_key_secret: "aliyun-secret".into(), ..Default::default() };
    assert!(aliyun.is_configured_for(Provider::Aliyun, ""));
    assert!(!aliyun.is_configured_for(Provider::Huaweicloud, ""), "another provider's key is not sent to Huawei Cloud");

    let env = env();
    env.set_http(|_| Ok(json!({"status_code": 200, "body_text": r#"{"DomainRecords":{"Record":[]}}"#})));
    let mut h = env.harness();
    let mut before = profile("example.com", "home", "ipv4");
    before["provider"] = json!("aliyun");
    env.fake.put_record("profiles", "hw", before, true);
    h.action("set_credentials", json!({"key": "hw", "access_key_id": "LTAI", "access_key_secret": "aliyun-secret"})).unwrap();
    assert_eq!(env.fake.data("status", "hw")["state"], "synced");

    let cloud = serve(&env, Cloud::default().zone("z1", "example.com."));
    env.fake.put_record("profiles", "hw", profile("example.com", "home", "ipv4"), true);
    h.reconcile().unwrap();
    assert_eq!(env.fake.data("status", "hw")["state"], "waiting_credentials");
    assert!(cloud.lock().unwrap().calls.is_empty());
    // The address is the one Aliyun has; Huawei Cloud still gets it.
    h.action("set_credentials", credentials("hw")).unwrap();
    assert_eq!(env.fake.data("status", "hw")["state"], "synced");
    assert_eq!(cloud.lock().unwrap().record_sets.len(), 1);
}

/// The same full name, but another zone holds it.
#[test]
fn a_profile_moved_to_another_zone_updates_it() {
    let env = env();
    let cloud = serve(&env, Cloud::default().zone("z1", "example.com."));
    let mut h = env.harness();
    env.fake.put_record("profiles", "hw", profile("example.com", "nas.lab", "ipv4"), true);
    h.action("set_credentials", credentials("hw")).unwrap();
    cloud.lock().unwrap().zones.push(("z2".into(), "lab.example.com.".into()));
    env.fake.put_record("profiles", "hw", profile("lab.example.com", "nas", "ipv4"), true);
    h.reconcile().unwrap();
    let sets: Vec<Value> = cloud.lock().unwrap().record_sets.iter().map(|set| json!([set["zone_id"], set["name"]])).collect();
    assert_eq!(sets, [json!(["z1", "nas.lab.example.com."]), json!(["z2", "nas.lab.example.com."])]);
}

#[test]
fn updates_of_one_profile_do_not_overlap_and_a_new_key_is_used_at_once() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    let cloud = serve(&env, Cloud::default().zone("z1", "example.com."));
    let sent = || std::mem::take(&mut cloud.lock().unwrap().calls).len();
    let jobs = || std::mem::take(&mut *env.dispatched.lock().unwrap());
    let state = || env.fake.data("status", "hw")["state"].clone();
    let mut h = env.harness();
    env.fake.put_record("profiles", "hw", profile("example.com", "home", "ipv4"), true);
    h.action("set_credentials", json!({"key": "hw", "huawei_access_key": AK, "huawei_secret_key": "mistyped"})).unwrap();
    let first = jobs();
    assert_eq!(first.len(), 1);
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": first[0].2})).unwrap();
    assert_eq!(sent(), 1);

    // The right key and a click on "update" before the job has reported.
    h.action("set_credentials", credentials("hw")).unwrap();
    h.action("trigger_update", json!({"key": "hw", "force": true})).unwrap();
    assert_eq!((jobs().len(), sent()), (0, 0), "one update at a time");
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    let second = jobs();
    assert_eq!((second.len(), &second[0].2["trigger"]), (1, &json!("manual")));
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": second[0].2})).unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    assert_eq!((state(), sent(), cloud.lock().unwrap().record_sets.len()), (json!("synced"), 3, 1));

    // Without a job the click has its result at once.
    h.action("trigger_update", json!({"key": "hw", "force": true})).unwrap();
    assert_eq!((state(), sent(), jobs().len()), (json!("unchanged"), 2, 0));

    // A new key is tried although the address is the same, and one that is put
    // right does not wait for the retry of the wrong one.
    for (key, result) in [("mistyped", "error"), (SK, "unchanged")] {
        h.action("set_credentials", json!({"key": "hw", "huawei_access_key": AK, "huawei_secret_key": key})).unwrap();
        let job = jobs();
        assert_eq!(job.len(), 1, "{result}");
        h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": job[0].2})).unwrap();
        h.fire_timer(WORK_DONE_TIMER).unwrap();
        assert_eq!(state(), result);
    }
    h.reconcile().unwrap();
    assert!(jobs().is_empty(), "up to date");
}
