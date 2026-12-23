//! How the providers' records are found, and what of a failure is shown.

use std::sync::{Arc, Mutex};

use veer_plugin::{json, Value};

use crate::message;
use crate::tests::TestEnv;

fn env() -> TestEnv {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env
}

fn profile(provider: &str, domain: &str, ttl: u32) -> Value {
    json!({"provider": provider, "domain": domain, "source_mode": "interface", "interface": "eth0", "ip_version": "ipv4", "ttl": ttl})
}

fn answer(body: Value) -> Result<Value, String> {
    Ok(json!({"status_code": 200, "body_text": body.to_string()}))
}

// ---- Cloudflare

#[test]
fn a_zone_named_like_the_record_is_found_after_its_parents() {
    let env = env();
    env.set_http(|req| {
        let path = req["url"].as_str().unwrap().trim_start_matches("https://api.cloudflare.com/client/v4").to_string();
        match path.as_str() {
            "/zones?name=co.zz" => answer(json!({"success": true, "result": []})),
            "/zones?name=example.co.zz" => answer(json!({"success": true, "result": [{"id": "z1"}]})),
            _ if path.starts_with("/zones/z1/dns_records") => answer(json!({"success": true, "result": []})),
            other => Err(format!("unexpected request: {other}")),
        }
    });
    let mut h = env.harness();
    env.fake.put_record("profiles", "cf", profile("cloudflare", "example.co.zz", 1), true);
    env.secrets_set("cred_cf", json!({"api_token": "tok-12345"}));
    let tested = h.query("test_profile", json!({"key": "cf"}));
    assert_eq!(tested["ok"], true, "{tested}");
    assert_eq!(env.http_requests.lock().unwrap().len(), 3);

    // Only "not found" leads to another name.
    env.set_http(|_req| Ok(json!({"status_code": 403, "body_text": r#"{"success": false, "errors": [{"code": 9109, "message": "Invalid access token"}]}"#})));
    env.http_requests.lock().unwrap().clear();
    let tested = h.query("test_profile", json!({"key": "cf"}));
    assert!(tested["records"][0]["message"].as_str().unwrap().contains("Invalid access token"), "{tested}");
    assert_eq!(env.http_requests.lock().unwrap().len(), 1);
}

// ---- Aliyun

fn param(url: &str, name: &str) -> String {
    url.split(['?', '&']).find_map(|part| part.strip_prefix(&format!("{name}="))).unwrap_or_default().to_string()
}

#[test]
fn an_aliyun_record_is_searched_on_every_page() {
    let env = env();
    let total = Arc::new(Mutex::new(json!(101)));
    let actions = Arc::new(Mutex::new(Vec::new()));
    let (sum, log) = (total.clone(), actions.clone());
    env.set_http(move |req| {
        let url = req["url"].as_str().unwrap();
        let (action, page) = (param(url, "Action"), param(url, "PageNumber"));
        log.lock().unwrap().push(format!("{action}{page}"));
        if action != "DescribeDomainRecords" {
            return answer(json!({"RecordId": "1"}));
        }
        let mut records: Vec<Value> = (0..100).map(|n| json!({"RR": format!("nas{n}"), "Type": "A", "Value": "1.1.1.1", "RecordId": "0"})).collect();
        if page == "2" && sum.lock().unwrap().as_u64() == Some(101) {
            records = vec![json!({"RR": "nas", "Type": "A", "Value": "1.1.1.1", "RecordId": "42"})];
        }
        let mut listed = json!({"DomainRecords": {"Record": records}});
        if !sum.lock().unwrap().is_null() {
            listed["TotalCount"] = sum.lock().unwrap().clone();
        }
        answer(listed)
    });
    let asked = || std::mem::take(&mut *actions.lock().unwrap());
    let mut h = env.harness();
    env.fake.put_record("profiles", "ali", profile("aliyun", "nas.example.com", 600), true);
    env.secrets_set("cred_ali", json!({"access_key_id": "LTAI1234", "access_key_secret": "sec-5678"}));
    let tested = h.query("test_profile", json!({"key": "ali"}));
    assert!(tested["records"][0]["message"].as_str().unwrap().contains("currently 1.1.1.1"), "{tested}");
    asked();
    h.reconcile().unwrap();
    assert_eq!(asked(), ["DescribeDomainRecords1", "DescribeDomainRecords2", "UpdateDomainRecord"]);

    // More than anyone looks through: nobody knows whether there is a record.
    *total.lock().unwrap() = json!(1_000_000);
    h.action("trigger_update", json!({"key": "ali"})).unwrap();
    let asked_for = asked();
    assert_eq!(asked_for.len(), 20);
    assert!(asked_for.iter().all(|action| action.starts_with("Describe")), "{asked_for:?}");
    assert_eq!(env.fake.data("status", "ali")["state"], "error");

    // An answer without a count is all there is.
    *total.lock().unwrap() = Value::Null;
    h.action("trigger_update", json!({"key": "ali"})).unwrap();
    assert_eq!(asked(), ["DescribeDomainRecords1", "AddDomainRecord"]);
}

/// What Aliyun is asked to change when the name has `records` (line, address),
/// each on a page of its own, and the outcome.
fn aliyun(records: &[(&str, &str)]) -> (Vec<String>, String) {
    let env = env();
    let changes = Arc::new(Mutex::new(Vec::new()));
    let log = changes.clone();
    let listed: Vec<(String, String)> = records.iter().map(|(line, ip)| (line.to_string(), ip.to_string())).collect();
    env.set_http(move |req| {
        let url = req["url"].as_str().unwrap();
        let action = param(url, "Action");
        if action != "DescribeDomainRecords" {
            log.lock().unwrap().push(format!("{action} {} {}", param(url, "RecordId"), param(url, "Line")).trim().to_string());
            return answer(json!({"RecordId": "1"}));
        }
        let page: usize = param(url, "PageNumber").parse().unwrap();
        let mut record = json!({"RR": "nas", "Type": "A", "Value": listed[page - 1].1, "RecordId": page.to_string(), "Line": listed[page - 1].0});
        if listed[page - 1].0.is_empty() {
            record.as_object_mut().unwrap().remove("Line");
        }
        answer(json!({"TotalCount": listed.len() * 100, "DomainRecords": {"Record": [record]}}))
    });
    let mut h = env.harness();
    env.fake.put_record("profiles", "ali", profile("aliyun", "nas.example.com", 600), true);
    env.secrets_set("cred_ali", json!({"access_key_id": "LTAI1234", "access_key_secret": "sec-5678"}));
    let tested = h.query("test_profile", json!({"key": "ali"}))["records"][0].clone();
    h.reconcile().unwrap();
    let status = env.fake.data("status", "ali");
    assert_eq!(tested["result"] == "error", status["state"] == "error", "{tested} {status}");
    let asked = changes.lock().unwrap().clone();
    (asked, tested["remote_ip"].as_str().unwrap_or("").to_string())
}

#[test]
fn an_aliyun_record_keeps_its_line() {
    let changed = |asked: &str, remote: &str| (vec![asked.to_string()], remote.to_string());
    assert_eq!(aliyun(&[("telecom", "1.1.1.1"), ("default", "2.2.2.2")]), changed("UpdateDomainRecord 2 default", "2.2.2.2"));
    assert_eq!(aliyun(&[("default", "2.2.2.2"), ("telecom", "1.1.1.1")]), changed("UpdateDomainRecord 1 default", "2.2.2.2"));
    assert_eq!(aliyun(&[("telecom", "1.1.1.1"), ("", "2.2.2.2")]), changed("UpdateDomainRecord 2", "2.2.2.2"));
    assert_eq!(aliyun(&[("telecom", "1.1.1.1")]), changed("UpdateDomainRecord 1 telecom", "1.1.1.1"));
    // Which of them is meant is not known.
    assert_eq!(aliyun(&[("telecom", "1.1.1.1"), ("unicom", "2.2.2.2")]), (vec![], String::new()));
}

// ---- DNSPod

/// What a form field that was percent-encoded says.
fn decoded(text: &str) -> String {
    let mut parts = text.split('%');
    let mut bytes = parts.next().unwrap().as_bytes().to_vec();
    for part in parts {
        bytes.push(u8::from_str_radix(&part[..2], 16).unwrap());
        bytes.extend_from_slice(&part.as_bytes()[2..]);
    }
    String::from_utf8(bytes).unwrap()
}

/// What DNSPod is asked for a profile with `line`, in both kinds of API, when
/// the name has `records` (line, or line and ID as `name#id`, and address),
/// and the outcome.
fn dnspod(line: &str, records: &[(&str, &str)]) -> Vec<(Vec<String>, String)> {
    [json!({"secret_id": "AKID1234", "secret_key": "SK456789"}), json!({"login_token": "12345,abcdef"})]
        .into_iter()
        .map(|creds| {
            let env = env();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let log = seen.clone();
            let listed: Vec<(String, String)> = records.iter().map(|(line, ip)| (line.to_string(), ip.to_string())).collect();
            env.set_http(move |req| {
                let action = req["headers"]["X-TC-Action"].as_str().unwrap_or("").to_string();
                let body = req["body_text"].as_str().unwrap_or("").to_string();
                let numbered = listed.iter().enumerate().map(|(n, (line, ip))| (n, line.split_once('#').unwrap_or((line, "")), ip));
                if action.is_empty() {
                    let url = req["url"].as_str().unwrap();
                    let action = url.rsplit('.').next().unwrap();
                    if action == "List" {
                        let records: Vec<Value> = numbered.map(|(n, (line, id), ip)| json!({"id": n.to_string(), "name": "home", "type": "A", "value": ip, "line": line, "line_id": id, "ttl": "600"})).collect();
                        return answer(json!({"status": {"code": "1"}, "records": records}));
                    }
                    log.lock().unwrap().push(format!("{action} {}{}", param(&body, "record_id"), decoded(&param(&body, "record_line"))));
                    return answer(json!({"status": {"code": "1"}}));
                }
                if action == "DescribeRecordList" {
                    let records: Vec<Value> = numbered
                        .map(|(n, (line, id), ip)| {
                            let id = id.parse::<u64>().map_or(json!(id), Value::from);
                            json!({"RecordId": n, "Name": "home", "Type": "A", "Value": ip, "Line": line, "LineId": id, "TTL": 600})
                        })
                        .collect();
                    return answer(json!({"Response": {"RecordList": records}}));
                }
                let body = serde_json::from_str::<Value>(&body).unwrap();
                let record = body["RecordId"].as_u64().map(|id| id.to_string()).unwrap_or_default();
                log.lock().unwrap().push(format!("{} {record}{}", action.trim_end_matches("Record"), body["RecordLine"].as_str().unwrap()));
                answer(json!({"Response": {"RecordId": 1}}))
            });
            let mut h = env.harness();
            let mut data = profile("dnspod", "home.example.com", 600);
            data["line"] = json!(line);
            env.fake.put_record("profiles", "p", data, true);
            env.secrets_set("cred_p", creds);
            let tested = h.query("test_profile", json!({"key": "p"}))["records"][0].clone();
            assert!(seen.lock().unwrap().is_empty());
            h.reconcile().unwrap();
            let status = env.fake.data("status", "p");
            assert_eq!(tested["result"] == "error", status["state"] == "error", "{tested} {status}");
            let asked = seen.lock().unwrap().clone();
            (asked, tested["remote_ip"].as_str().unwrap_or("").to_string())
        })
        .collect()
}

#[test]
fn a_dnspod_profile_updates_the_record_of_its_line() {
    let both = |asked: &str, remote: &str| vec![(asked.split_terminator(',').map(str::to_string).collect::<Vec<_>>(), remote.to_string()); 2];
    let lines = [("电信", "1.1.1.1"), ("联通", "2.2.2.2")];
    assert_eq!(dnspod("联通", &lines), both("Modify 1联通", "2.2.2.2"));
    assert_eq!(dnspod("移动", &lines), both("Create 移动", ""));
    assert_eq!(dnspod("unicom", &[("Telecom", "1.1.1.1"), ("Unicom", "2.2.2.2")]), both("Modify 1Unicom", "2.2.2.2"));
    assert_eq!(dnspod("", &lines), both("Create 默认", ""));
    assert_eq!(dnspod("", &[("电信", "1.1.1.1"), ("默认", "2.2.2.2")]), both("Modify 1默认", "2.2.2.2"));
}

/// Two profiles can have one name, one of them for the default line.
#[test]
fn the_default_line_of_dnspod_has_several_names() {
    let both = |asked: &str, remote: &str| vec![(vec![asked.to_string()], remote.to_string()); 2];
    for line in ["", "默认", "default", "DEFAULT"] {
        assert_eq!(dnspod(line, &[("默认", "1.1.1.1")]), both("Modify 0默认", "1.1.1.1"), "{line}");
        assert_eq!(dnspod(line, &[("Default", "1.1.1.1")]), both("Modify 0Default", "1.1.1.1"), "{line}");
        assert_eq!(dnspod(line, &[("Standard#0", "1.1.1.1")]), both("Modify 0Standard", "1.1.1.1"), "{line}");
        assert_eq!(dnspod(line, &[("", "1.1.1.1")]), both("Modify 0默认", "1.1.1.1"), "{line}");
        assert_eq!(dnspod(line, &[("电信", "1.1.1.1")]), both("Create 默认", ""), "{line}");
        assert_eq!(dnspod(line, &[("电信#10=0", "1.1.1.1")]), both("Create 默认", ""), "{line}");
        assert_eq!(dnspod(line, &[("#10=0", "1.1.1.1")]), both("Create 默认", ""), "{line}");
    }
    for name in ["默认", "Default", "Standard#0", ""] {
        assert_eq!(dnspod("电信", &[(name, "1.1.1.1")]), both("Create 电信", ""), "{name}");
    }
}

#[test]
fn a_changed_ttl_reaches_dnspod_with_a_token_too() {
    let env = env();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let log = sent.clone();
    env.set_http(move |req| {
        let body = req["body_text"].as_str().unwrap();
        if req["url"].as_str().unwrap().ends_with("Record.List") {
            return answer(json!({"status": {"code": "1"}, "records": [{"id": "7", "name": "home", "type": "A", "value": "9.9.9.9", "line": "默认", "ttl": "600"}]}));
        }
        log.lock().unwrap().push(param(body, "ttl"));
        answer(json!({"status": {"code": "1"}}))
    });
    let mut h = env.harness();
    env.secrets_set("cred_p", json!({"login_token": "12345,abcdef"}));
    env.fake.put_record("profiles", "p", profile("dnspod", "home.example.com", 600), true);
    h.reconcile().unwrap();
    assert!(sent.lock().unwrap().is_empty(), "it is as it should be");
    env.fake.put_record("profiles", "p", profile("dnspod", "home.example.com", 3600), true);
    h.reconcile().unwrap();
    assert_eq!(*sent.lock().unwrap(), ["3600"]);
}

// ---- What is shown of a failure

/// The host names the whole URL of a failed request.
fn refused(req: &Value) -> Result<Value, String> {
    Err(format!("net.http.request: Get {:?}: dial tcp: connection refused", req["url"].as_str().unwrap()))
}

/// Most servers repeat the path of what they do not know.
fn not_found(req: &Value) -> Result<Value, String> {
    let path = req["url"].as_str().unwrap().trim_start_matches("https://hook.example.test");
    Ok(json!({"status_code": 404, "body_text": format!("Cannot POST {path}")}))
}

fn moved(req: &Value) -> Result<Value, String> {
    let url = req["url"].as_str().unwrap();
    let path = url.trim_start_matches("https://hook.example.test");
    Err(format!("Post {url:?}: failed to parse Location header \"{path}%zz\": parse \"{path}%zz\": invalid URL escape \"%zz\""))
}

#[test]
fn no_part_of_a_secret_is_stored_or_shown() {
    let error_page = |_req: &Value| Ok(json!({"status_code": 500, "body_text": format!("{}SECRET99+/= x", "-".repeat(150))}));
    let answered = |req: &Value| not_found(req).map(|answer| json!({"status_code": 200, "body_text": answer["body_text"]}));
    for (place, url, answer, reason) in [
        ("credentials", "https://hook.example.test/u?key=SECRET99&ip={ip}", refused as fn(&Value) -> _, "connection refused"),
        ("credentials", "https://SECRET99:pw@hook.example.test/u?ip={ip}", refused, "connection refused"),
        ("credentials", "https://hook.example.test/SECRET99/u?ip={ip}", not_found, "webhook returned HTTP 404"),
        ("credentials", "https://hook.example.test/u?key=SECRET99", not_found, "webhook returned HTTP 404"),
        ("credentials", "https://hook.example.test/SECRET99/u?ip={ip}", answered, "did not contain expected marker 'good'"),
        ("credentials", "https://hook.example.test/SECRET99/u?ip={ip}", moved, "failed to parse Location header"),
        ("profile", "https://hook.example.test/u?t={token}&ip={ip}", refused, "connection refused"),
        ("profile", "https://hook.example.test/u?t={token}&ip={ip}", error_page, "HTTP 500: ---"),
        ("profile", "https://hook.example.test/u?t={token}&ip={ip}", not_found, "HTTP 404: Cannot POST /u?t=[redacted]&ip=9.9.9.9"),
        ("profile", "https://{token}.example.test/u?ip={ip}", refused, "connection refused"),
    ] {
        let env = env();
        env.set_http(answer);
        let mut h = env.harness();
        let mut data = profile("webhook", "", 300);
        data["webhook_url"] = json!(if place == "profile" { url } else { "https://hook.example.test/" });
        data["webhook_expect"] = json!("good");
        env.fake.put_record("profiles", "wh", data, true);
        let secret_url = if place == "profile" { "" } else { url };
        h.action("set_credentials", json!({"key": "wh", "webhook_url": secret_url, "secret_token": "SECRET99+/= x"})).unwrap();
        let tested = h.query("test_profile", json!({"key": "wh"}));
        let status = h.query("status", json!({}));
        let error = status["profiles"][0]["last_error"].as_str().unwrap().to_string();
        assert!(error.contains(reason), "{error}");
        for shown in [tested, status, env.fake.data("status", "wh"), env.fake.kv("ddns_state_wh").unwrap(), env.fake.kv("ddns_history").unwrap()] {
            assert!(!shown.to_string().to_lowercase().contains("secret99"), "{shown}");
        }
    }
}

#[test]
fn urls_in_errors_are_cut_down_to_their_host() {
    let short = message::shorten_urls;
    assert_eq!(short(r#"Get "https://u:p@a.test:8443/x?k=S&ip=1": refused"#), r#"Get "https://a.test:8443": refused"#);
    assert_eq!(short(r#"Get "http://a.test/\"S\\": timeout; Get "https://b.test?S": eof"#), r#"Get "http://a.test": timeout; Get "https://b.test": eof"#);
    assert_eq!(short(r#"Get "https://a.test/S"#), r#"Get "https://a.test"#);
    assert_eq!(short("no URL in \"quotes\""), "no URL in \"quotes\"");
    assert_eq!(short(&short(r#"Get "https://a.test/x": refused"#)), r#"Get "https://a.test": refused"#);

    assert_eq!(message::cut("a\nb", 10), "a b");
    assert_eq!(message::cut("家家", 4), "家…");
}
