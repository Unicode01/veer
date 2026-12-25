use std::collections::{BTreeMap, HashMap};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

use veer_plugin::testing::{FakeHost, Harness};
use veer_plugin::{json, MsgKind, Outcome, Value};

use crate::config::{Credentials, Profile};
use crate::crypto::{base64_encode, hex_encode, hmac_sha1, hmac_sha256, percent_encode, sha1, sha256};
use crate::ip::{extract_ip_from_text, is_global_v4, is_global_v6, is_usable_v4, is_usable_v6};
use crate::providers::{sign_aliyun_query, sign_tc3_authorization};
use crate::{Ddns, CLOCK_SHIFT_MS, EVENT_TIMER, PERIODIC_TIMER, SYNC_WORK_HANDLER, WATCHDOG_TIMER, WORK_DONE_TIMER};

const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/plugin.json");

pub(crate) struct TestEnv {
    pub(crate) fake: Arc<FakeHost>,
    secrets: Arc<Mutex<HashMap<String, Value>>>,
    links: Arc<Mutex<HashMap<String, Value>>>,
    wans: Arc<Mutex<HashMap<String, Value>>>,
    pub(crate) http_requests: Arc<Mutex<Vec<Value>>>,
    pub(crate) dispatched: Arc<Mutex<Vec<(String, String, Value)>>>,
}

impl TestEnv {
    pub(crate) fn new(enable_worker: bool) -> Self {
        let fake = FakeHost::new();
        let secrets = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let links = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let wans = Arc::new(Mutex::new(HashMap::<String, Value>::new()));
        let http_requests = Arc::new(Mutex::new(Vec::<Value>::new()));
        let dispatched = Arc::new(Mutex::new(Vec::<(String, String, Value)>::new()));

        let s_get = secrets.clone();
        fake.adapter("secret.get", move |args| {
            let key = args.first().and_then(Value::as_str).unwrap_or("");
            Ok(s_get.lock().unwrap().get(key).cloned().unwrap_or(Value::Null))
        });
        let s_set = secrets.clone();
        fake.adapter("secret.set", move |args| {
            let key = args.first().and_then(Value::as_str).unwrap_or("").to_string();
            let val = args.get(1).cloned().unwrap_or(Value::Null);
            s_set.lock().unwrap().insert(key, val);
            Ok(Value::Null)
        });
        let s_del = secrets.clone();
        fake.adapter("secret.delete", move |args| {
            let key = args.first().and_then(Value::as_str).unwrap_or("");
            s_del.lock().unwrap().remove(key);
            Ok(Value::Null)
        });

        let l_get = links.clone();
        fake.adapter("net.link.get", move |args| {
            let name = args.first().and_then(Value::as_str).unwrap_or("");
            Ok(l_get.lock().unwrap().get(name).cloned().unwrap_or(Value::Null))
        });
        let l_list = links.clone();
        fake.adapter("net.link.list", move |_args| {
            Ok(Value::Array(l_list.lock().unwrap().values().cloned().collect()))
        });

        let w_get = wans.clone();
        fake.adapter("plugins.resources.get", move |args| {
            let plugin = args.first().and_then(Value::as_str).unwrap_or("");
            let res = args.get(1).and_then(Value::as_str).unwrap_or("");
            let key = args.get(2).and_then(Value::as_str).unwrap_or("");
            if plugin == "wan_core" && res == "status" {
                Ok(w_get.lock().unwrap().get(key).cloned().unwrap_or(Value::Null))
            } else {
                Ok(Value::Null)
            }
        });
        let w_list = wans.clone();
        fake.adapter("plugins.resources.list", move |args| {
            let plugin = args.first().and_then(Value::as_str).unwrap_or("");
            let res = args.get(1).and_then(Value::as_str).unwrap_or("");
            if plugin == "wan_core" && res == "status" {
                Ok(Value::Array(w_list.lock().unwrap().values().cloned().collect()))
            } else {
                Ok(Value::Array(Vec::new()))
            }
        });

        fake.adapter("crypto.randomBytes", |_args| Ok(json!({"hex": "00112233445566778899aabb"})));

        if enable_worker {
            let disp = dispatched.clone();
            fake.adapter("worker.dispatch", move |args| {
                let name = args.first().and_then(Value::as_str).unwrap_or("").to_string();
                let handler = args.get(1).and_then(Value::as_str).unwrap_or("").to_string();
                let payload = args.get(2).cloned().unwrap_or(Value::Null);
                disp.lock().unwrap().push((name, handler, payload));
                Ok(json!({"queued": true}))
            });
        }

        TestEnv { fake, secrets, links, wans, http_requests, dispatched }
    }

    pub(crate) fn set_http(&self, mut responder: impl FnMut(&Value) -> Result<Value, String> + Send + 'static) {
        let log = self.http_requests.clone();
        self.fake.adapter("net.http.request", move |args| {
            let req = args.first().cloned().unwrap_or(Value::Null);
            log.lock().unwrap().push(req.clone());
            responder(&req)
        });
    }

    pub(crate) fn secrets_set(&self, key: &str, value: Value) {
        self.secrets.lock().unwrap().insert(key.to_string(), value);
    }

    pub(crate) fn set_wan(&self, key: &str, data: Value) {
        self.wans.lock().unwrap().insert(key.to_string(), json!({"key": key, "enabled": true, "data": data}));
    }

    pub(crate) fn set_link(&self, name: &str, addresses: &[&str], up: bool) {
        self.links.lock().unwrap().insert(
            name.to_string(),
            json!({"name": name, "up": up, "kind": "ether", "addresses": addresses}),
        );
    }

    pub(crate) fn harness(&self) -> Harness<Ddns> {
        Harness::<Ddns>::load(MANIFEST, self.fake.clone())
    }
}

// ---- Crypto & signing vectors

#[test]
fn crypto_primitives_match_standard_vectors() {
    // FIPS 180-4 / RFC 3174 SHA-1
    assert_eq!(hex_encode(&sha1(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(hex_encode(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    // FIPS 180-4 SHA-256
    assert_eq!(
        hex_encode(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        hex_encode(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    // RFC 2202 HMAC-SHA1 case 2
    assert_eq!(
        hex_encode(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
    // RFC 4231 HMAC-SHA256 case 2
    assert_eq!(
        hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    // Base64 & RFC 3986 percent encoding
    assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64_encode(b"f"), "Zg==");
    assert_eq!(percent_encode("a b~*/+:"), "a%20b~%2A%2F%2B%3A");
}

#[test]
fn aliyun_and_tc3_signatures_are_deterministic_and_well_formed() {
    let mut params = BTreeMap::new();
    params.insert("Action".to_string(), "DescribeDomainRecords".to_string());
    params.insert("DomainName".to_string(), "example.com".to_string());
    params.insert("Format".to_string(), "JSON".to_string());
    params.insert("Timestamp".to_string(), "2026-12-13T12:00:00Z".to_string());
    let query = sign_aliyun_query(&params, "testsecret");
    assert!(query.contains("Action=DescribeDomainRecords"));
    assert!(query.contains("Timestamp=2026-12-13T12%3A00%3A00Z"));
    assert!(query.contains("&Signature="));
    assert!(!query.contains("testsecret"));

    let auth = sign_tc3_authorization(
        "AKIDEXAMPLE",
        "SECRETKEYEXAMPLE",
        "dnspod",
        "dnspod.tencentcloudapi.com",
        "DescribeRecordList",
        r#"{"Domain":"example.com"}"#,
        1_797_163_200,
    );
    assert!(auth.starts_with("TC3-HMAC-SHA256 Credential=AKIDEXAMPLE/2026-12-13/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature="));
    let sig = auth.split("Signature=").nth(1).unwrap();
    assert_eq!(sig.len(), 64);
    assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
}

// ---- Config & IP classification

#[test]
fn profile_validation_and_domain_splitting() {
    let rec = json!({
        "key": "home",
        "enabled": true,
        "data": {
            "provider": "cloudflare",
            "domain": "home.example.com.",
            "source_mode": "wan",
            "ip_version": "both",
            "ttl": 1
        }
    });
    let p = Profile::from_record(&rec).unwrap();
    assert_eq!(p.split_domain(), ("example.com".to_string(), "home".to_string(), "home.example.com".to_string()));
    assert_eq!(p.ttl, 1);

    let explicit = json!({
        "key": "root",
        "enabled": true,
        "data": {
            "provider": "aliyun",
            "domain": "example.com",
            "record": "@",
            "source_mode": "interface",
            "interface": "eth0",
            "ttl": 600
        }
    });
    let p2 = Profile::from_record(&explicit).unwrap();
    assert_eq!(p2.split_domain(), ("example.com".to_string(), "@".to_string(), "example.com".to_string()));

    // Without a record name the domain is the full name, or a zone of its own.
    let split = |domain: &str| {
        let (zone, rr, fqdn) = Profile::from_record(&json!({"key": "k", "data": {"provider": "aliyun", "domain": domain}})).unwrap().split_domain();
        assert_eq!(fqdn, domain);
        format!("{rr} {zone}")
    };
    assert_eq!(split("example.com"), "@ example.com");
    assert_eq!(split("example.com.cn"), "@ example.com.cn");
    assert_eq!(split("example.co.uk"), "@ example.co.uk");
    assert_eq!(split("nas.example.com.cn"), "nas example.com.cn");
    assert_eq!(split("nas.home.example.com"), "nas home.example.com");
    assert_eq!(split("nas.ab.de"), "nas ab.de");
    assert_eq!(split("com.cn"), "@ com.cn");

    // The free plans of Aliyun and DNSPod refuse a shorter one.
    let ttl = |provider: &str| Profile::from_record(&json!({"key": "k", "data": {"provider": provider, "domain": "a.com", "webhook_url": "https://x.test"}})).unwrap().ttl;
    assert_eq!(["cloudflare", "aliyun", "dnspod", "huaweicloud", "webhook"].map(ttl), [1, 600, 600, 300, 300]);

    // The host's schema counts characters.
    let named = |field: &str, count: usize| {
        let mut data = json!({"provider": "webhook", "webhook_url": "https://x.test"});
        data[field] = json!("家".repeat(count));
        Profile::from_record(&json!({"key": "k", "data": data})).is_ok()
    };
    for (field, most) in [("name", 64), ("line", 64), ("webhook_expect", 256), ("webhook_body", 4096)] {
        assert!(named(field, most), "{field}");
        assert!(!named(field, most + 1), "{field}");
    }

    // Boundary rejections
    assert!(Profile::from_record(&json!({"key": "bad", "data": {"provider": "unknown", "domain": "a.com"}})).is_err());
    assert!(Profile::from_record(&json!({"key": "bad", "data": {"provider": "aliyun", "domain": "a.com", "ttl": 1}})).is_err());
    assert!(Profile::from_record(&json!({"key": "bad", "data": {"provider": "cloudflare", "domain": "localhost"}})).is_err());
    assert!(Profile::from_record(&json!({"key": "bad", "data": {"provider": "cloudflare", "domain": "a.com", "source_mode": "interface"}})).is_err());
    assert!(Profile::from_record(&json!({"key": "bad", "data": {"provider": "cloudflare", "domain": "a.com", "interval_seconds": 15}})).is_err());
    assert!(Profile::from_record(&json!({"key": "bad", "data": {"provider": "webhook", "webhook_url": "ftp://x.test"}})).is_err());
    assert!(Profile::from_record(&json!({"key": "bad", "data": {"provider": "webhook", "webhook_headers": {"Host": "evil.com"}}})).is_err());
}

#[test]
fn ip_filtering_and_text_extraction() {
    assert!(is_global_v4(Ipv4Addr::new(1, 1, 1, 1)));
    assert!(!is_global_v4(Ipv4Addr::new(192, 168, 1, 1)));
    assert!(!is_global_v4(Ipv4Addr::new(100, 64, 0, 1)));
    assert!(!is_global_v4(Ipv4Addr::new(192, 0, 0, 2)));
    assert!(is_global_v4(Ipv4Addr::new(192, 0, 1, 2)));
    assert!(is_usable_v4(Ipv4Addr::new(192, 0, 0, 2), true));
    assert!(!is_global_v4(Ipv4Addr::new(127, 0, 0, 1)));
    assert!(is_usable_v4(Ipv4Addr::new(192, 168, 1, 10), true));
    assert!(!is_usable_v4(Ipv4Addr::new(169, 254, 1, 1), true));

    assert!(is_global_v6("2606:4700::1".parse::<Ipv6Addr>().unwrap()));
    assert!(!is_global_v6("fd00::1".parse::<Ipv6Addr>().unwrap()));
    assert!(!is_global_v6("fe80::1".parse::<Ipv6Addr>().unwrap()));
    assert!(is_usable_v6("fd00::1".parse::<Ipv6Addr>().unwrap(), true));
    assert!(!is_usable_v6("fe80::1".parse::<Ipv6Addr>().unwrap(), true));

    assert_eq!(extract_ip_from_text("198.51.100.42\n").unwrap().to_string(), "198.51.100.42");
    assert_eq!(extract_ip_from_text(r#"{"ip":"2606:4700::1"}"#).unwrap().to_string(), "2606:4700::1");
    assert!(extract_ip_from_text("not an ip").is_none());
}

/// Without a WAN of the WAN plugin to go by.
#[test]
fn the_line_with_a_carrier_is_the_one_to_go_out_by() {
    let env = TestEnv::new(false);
    let host = env.fake.host();
    // In the order of the kernel.
    let links = Arc::new(Mutex::new(Vec::<Value>::new()));
    let listed = links.clone();
    env.fake.adapter("net.link.list", move |_args| Ok(Value::Array(listed.lock().unwrap().clone())));
    let line = |name: &str, address: &str, up: bool, oper_state: &str| {
        let link = json!({"name": name, "up": up, "oper_state": oper_state, "addresses": [address]});
        let mut links = links.lock().unwrap();
        match links.iter_mut().find(|link| link["name"] == name) {
            Some(known) => *known = link,
            None => links.push(link),
        }
    };
    let chosen = || crate::ip::pick_default_egress_interface(&host).unwrap_or_default();
    line("eth0", "192.168.7.2/24", true, "down");
    assert_eq!(chosen(), "eth0", "the only address");
    line("eth1", "192.168.8.2/24", true, "up");
    assert_eq!(chosen(), "eth1", "behind a router");
    line("wan1", "1.2.3.4/24", true, "down");
    assert_eq!(chosen(), "wan1", "the only public address");
    line("wan2", "1.2.4.4/24", true, "unknown");
    assert_eq!(chosen(), "wan2");
    line("wan1", "1.2.3.4/24", true, "up");
    assert_eq!(chosen(), "wan1");
    line("wan1", "1.2.3.4/24", false, "down");
    assert_eq!(chosen(), "wan2");
}

#[test]
fn credential_redaction_strips_all_secret_fields() {
    let creds = Credentials {
        api_token: "cf-super-secret-token".to_string(),
        access_key_secret: "aliyun-secret-999".to_string(),
        secret_key: "tc3-key-xyz".to_string(),
        webhook_url: "https://hooks.example.com/update?token=secret123".to_string(),
        ..Credentials::default()
    };
    let leaked = "failed calling https://hooks.example.com/update?token=secret123 with cf-super-secret-token and aliyun-secret-999";
    let redacted = creds.redact(leaked);
    assert!(!redacted.contains("cf-super-secret-token"));
    assert!(!redacted.contains("aliyun-secret-999"));
    assert!(!redacted.contains("secret123"));
    assert!(redacted.contains("[redacted]"));

    // A URL has a token in another form, and may have one as a part.
    let creds = Credentials {
        secret_token: "a+b/c=dd".to_string(),
        webhook_url: "https://hooks.example.com/a+b/c=dd/SECRET99".to_string(),
        ..Credentials::default()
    };
    assert_eq!(creds.redact("at ?token=a%2Bb%2Fc%3Ddd: refused"), "at ?token=[redacted]: refused");
    assert_eq!(creds.redact("at https://hooks.example.com/a+b/c=dd/SECRET99"), "at [redacted]");

    // What a service repeats of a request need not be the value as entered.
    let creds = Credentials {
        login_token: "12345, dnspod-token".to_string(),
        auth_header_value: "Bearer header-token".to_string(),
        basic_user: "me".to_string(),
        basic_password: "pass word".to_string(),
        ..Credentials::default()
    };
    let sent = format!("Basic {} / {} / header-token / dnspod-token / Bearer", base64_encode(b"me:pass word"), "pass word");
    assert_eq!(creds.redact(&sent), "Basic [redacted] / [redacted] / [redacted] / [redacted] / Bearer");
    let user_only = Credentials { basic_user: "someone".to_string(), ..Credentials::default() };
    assert_eq!(user_only.redact("no user someone"), "no user someone");
}

// ---- Provider end-to-end flows

#[test]
fn cloudflare_dual_stack_updates_on_wan_and_net_addr_events() {
    let env = TestEnv::new(false);
    env.set_wan(
        "default",
        json!({
            "usable": true,
            "local_interface": "veerwan0",
            "wan_interface": "eth1",
            "ipv4": "1.2.3.4",
            "ipv6": "2606:4700::10"
        }),
    );
    env.set_link("veerwan0", &["1.2.3.4/32", "2606:4700::10/128"], true);

    env.set_http(|req| {
        let method = req["method"].as_str().unwrap_or("");
        let url = req["url"].as_str().unwrap_or("");
        assert_eq!(req["headers"]["Authorization"], "Bearer cf-token-123456");
        if method == "GET" && url.contains("/zones?name=example.com") {
            return Ok(json!({"status_code": 200, "body_text": r#"{"success":true,"result":[{"id":"zone-1","name":"example.com"}]}"#}));
        }
        if method == "GET" && url.contains("type=A&") {
            return Ok(json!({"status_code": 200, "body_text": r#"{"success":true,"result":[{"id":"rec-v4","type":"A","name":"home.example.com","content":"1.2.3.1","ttl":1,"proxied":false}]}"#}));
        }
        if method == "GET" && url.contains("type=AAAA&") {
            return Ok(json!({"status_code": 200, "body_text": r#"{"success":true,"result":[]}"#}));
        }
        if method == "PATCH" && url.contains("/dns_records/rec-v4") {
            return Ok(json!({"status_code": 200, "body_text": r#"{"success":true,"result":{"id":"rec-v4"}}"#}));
        }
        if method == "POST" && url.ends_with("/zones/zone-1/dns_records") {
            return Ok(json!({"status_code": 200, "body_text": r#"{"success":true,"result":{"id":"rec-v6"}}"#}));
        }
        Err(format!("unexpected request: {method} {url}"))
    });

    let mut h = env.harness();
    env.fake.put_record(
        "profiles",
        "cf_home",
        json!({
            "name": "Home CF",
            "provider": "cloudflare",
            "domain": "home.example.com",
            "source_mode": "wan",
            "wan_id": "default",
            "ip_version": "both",
            "ttl": 1,
            "proxied": false,
            "interval_seconds": 300
        }),
        true,
    );

    // Without credentials -> waiting_credentials, no HTTP call
    h.reconcile().unwrap();
    assert_eq!(env.fake.data("status", "cf_home")["state"], "waiting_credentials");
    assert!(env.http_requests.lock().unwrap().is_empty());

    // Store credentials in host secret store -> triggers reconcile & dual-stack update
    h.action("set_credentials", json!({"key": "cf_home", "api_token": "cf-token-123456"})).unwrap();
    let st = env.fake.data("status", "cf_home");
    assert_eq!(st["state"], "synced");
    assert_eq!(st["last_ipv4"], "1.2.3.4");
    assert_eq!(st["last_ipv6"], "2606:4700::10");
    assert_eq!(st["credential_configured"], true);
    // Secret must never leak into status or profiles
    assert!(!st.to_string().contains("cf-token-123456"));

    // Dry-run test_profile must not issue PATCH/POST
    env.http_requests.lock().unwrap().clear();
    let test_res = h.query("test_profile", json!({"key": "cf_home"}));
    assert_eq!(test_res["ok"], true);
    assert_eq!(test_res["dry_run"], true);
    assert_eq!(test_res["records"].as_array().unwrap().len(), 2);
    assert!(env.http_requests.lock().unwrap().iter().all(|r| r["method"] == "GET"));

    // Simulate WAN IPv4 change + net.addr event -> arms debounce timer -> updates IPv4 only
    env.http_requests.lock().unwrap().clear();
    env.set_wan(
        "default",
        json!({
            "usable": true,
            "local_interface": "veerwan0",
            "wan_interface": "eth1",
            "ipv4": "5.6.7.8",
            "ipv6": "2606:4700::10"
        }),
    );
    h.emit("net.addr", json!({"operation": "add", "interface": "veerwan0", "cidr": "5.6.7.8/32"})).unwrap();
    assert!(env.fake.timer(EVENT_TIMER).is_some());
    h.fire_timer(EVENT_TIMER).unwrap();
    let st2 = env.fake.data("status", "cf_home");
    assert_eq!(st2["last_ipv4"], "5.6.7.8");
    assert_eq!(st2["last_ipv6"], "2606:4700::10");
    assert!(env.http_requests.lock().unwrap().iter().any(|r| r["method"] == "PATCH" && r["body_text"].as_str().unwrap_or("").contains("5.6.7.8")));
}

#[test]
fn aliyun_creates_and_updates_records_with_signed_queries() {
    let env = TestEnv::new(false);
    env.set_link("eth1", &["8.8.4.4/24"], true);
    let created = Arc::new(Mutex::new(false));
    let created_flag = created.clone();
    env.set_http(move |req| {
        let url = req["url"].as_str().unwrap_or("");
        assert!(url.contains("SignatureMethod=HMAC-SHA1"));
        assert!(url.contains("Signature="));
        if url.contains("Action=DescribeDomainRecords") {
            if *created_flag.lock().unwrap() {
                Ok(json!({"status_code": 200, "body_text": r#"{"DomainRecords":{"Record":[{"RecordId":"ali-1","RR":"nas","Type":"A","Value":"8.8.4.4","TTL":600}]}}"#}))
            } else {
                Ok(json!({"status_code": 200, "body_text": r#"{"DomainRecords":{"Record":[]}}"#}))
            }
        } else if url.contains("Action=AddDomainRecord") {
            assert!(url.contains("DomainName=example.cn"));
            assert!(url.contains("RR=nas"));
            assert!(url.contains("Value=8.8.4.4"));
            *created_flag.lock().unwrap() = true;
            Ok(json!({"status_code": 200, "body_text": r#"{"RecordId":"ali-1"}"#}))
        } else {
            Err(format!("unexpected aliyun url: {url}"))
        }
    });

    let mut h = env.harness();
    env.fake.put_record(
        "profiles",
        "ali_nas",
        json!({
            "name": "Aliyun NAS",
            "provider": "aliyun",
            "domain": "example.cn",
            "record": "nas",
            "source_mode": "interface",
            "interface": "eth1",
            "ip_version": "ipv4",
            "ttl": 600,
            "interval_seconds": 0
        }),
        true,
    );
    h.action("set_credentials", json!({"key": "ali_nas", "access_key_id": "LTAI-ID", "access_key_secret": "LTAI-SECRET-XYZ"})).unwrap();
    let st = env.fake.data("status", "ali_nas");
    assert_eq!(st["state"], "synced");
    assert_eq!(st["last_ipv4"], "8.8.4.4");

    // Re-trigger with force=true when remote already matches -> unchanged
    h.action("trigger_update", json!({"key": "ali_nas", "force": true})).unwrap();
    assert_eq!(env.fake.data("status", "ali_nas")["state"], "unchanged");
}

#[test]
fn dnspod_supports_both_tc3_and_classic_token_modes() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|req| {
        let url = req["url"].as_str().unwrap_or("");
        if url.contains("dnspod.tencentcloudapi.com") {
            let action = req["headers"]["X-TC-Action"].as_str().unwrap_or("");
            assert!(req["headers"]["Authorization"].as_str().unwrap_or("").starts_with("TC3-HMAC-SHA256 "));
            if action == "DescribeRecordList" {
                return Ok(json!({"status_code": 200, "body_text": r#"{"Response":{"Error":{"Code":"ResourceNotFound.NoDataOfRecord","Message":"empty"}}}"#}));
            }
            if action == "CreateRecord" {
                let body = req["body_text"].as_str().unwrap_or("");
                assert!(body.contains(r#""Value":"9.9.9.9""#));
                return Ok(json!({"status_code": 200, "body_text": r#"{"Response":{"RecordId":42}}"#}));
            }
        }
        if url.contains("dnsapi.cn/Record.List") {
            return Ok(json!({"status_code": 200, "body_text": r#"{"status":{"code":"1"},"records":[{"id":"77","name":"office","type":"A","value":"9.9.9.1","line":"默认"}]}"#}));
        }
        if url.contains("dnsapi.cn/Record.Modify") {
            assert!(req["body_text"].as_str().unwrap_or("").contains("value=9.9.9.9"));
            return Ok(json!({"status_code": 200, "body_text": r#"{"status":{"code":"1","message":"ok"}}"#}));
        }
        Err(format!("unexpected dnspod request: {url}"))
    });

    let mut h = env.harness();
    env.fake.put_record(
        "profiles",
        "tc3",
        json!({"name": "TC3", "provider": "dnspod", "domain": "sub.example.org", "source_mode": "interface", "interface": "eth0", "ttl": 600}),
        true,
    );
    h.action("set_credentials", json!({"key": "tc3", "secret_id": "AKID123", "secret_key": "SK456789"})).unwrap();
    assert_eq!(env.fake.data("status", "tc3")["state"], "synced");

    env.fake.put_record(
        "profiles",
        "legacy",
        json!({"name": "Legacy", "provider": "dnspod", "domain": "example.org", "record": "office", "source_mode": "interface", "interface": "eth0", "ttl": 600}),
        true,
    );
    h.action("set_credentials", json!({"key": "legacy", "login_token": "12345,abcdef012345"})).unwrap();
    assert_eq!(env.fake.data("status", "legacy")["state"], "synced");
}

/// The address is the same, but the new record does not have it yet.
#[test]
fn a_profile_pointed_at_another_record_updates_it() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let profile = |host: &str| {
        json!({
            "name": "Moved",
            "provider": "webhook",
            "domain": format!("{host}.example.com"),
            "source_mode": "interface",
            "interface": "eth0",
            "webhook_url": "https://hook.example.test/update?host={fqdn}&ip={ip}",
            "webhook_method": "GET"
        })
    };
    let sent = || std::mem::take(&mut *env.http_requests.lock().unwrap()).iter().map(|req| req["url"].as_str().unwrap().to_string()).collect::<Vec<_>>();

    let mut h = env.harness();
    env.fake.put_record("profiles", "moved", profile("old"), true);
    h.reconcile().unwrap();
    assert_eq!(sent(), ["https://hook.example.test/update?host=old.example.com&ip=9.9.9.9"]);
    h.reconcile().unwrap();
    assert!(sent().is_empty(), "nothing changed");

    env.fake.put_record("profiles", "moved", profile("new"), true);
    h.reconcile().unwrap();
    assert_eq!(sent(), ["https://hook.example.test/update?host=new.example.com&ip=9.9.9.9"]);
    h.reconcile().unwrap();
    assert!(sent().is_empty(), "nothing changed since");
}

/// An answer that was taken for a success may be none, and the other way round.
#[test]
fn a_changed_expected_response_asks_the_server_again() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "KO"})));
    let mut h = env.harness();
    let mut state_with = |expect: &str| {
        let mut data = webhook("eth0", "ipv4", 0);
        if !expect.is_empty() {
            data["webhook_expect"] = json!(expect);
        }
        env.fake.put_record("profiles", "duck", data, true);
        h.reconcile().unwrap();
        let sent = std::mem::take(&mut *env.http_requests.lock().unwrap()).len();
        (sent, env.fake.data("status", "duck")["state"].as_str().unwrap().to_string())
    };
    for (expect, sent, state) in [("", 1, "synced"), ("OK", 1, "error"), ("OK", 0, "error"), ("KO", 1, "synced"), ("KO", 0, "synced")] {
        assert_eq!(state_with(expect), (sent, state.to_string()), "{expect}");
    }

    // The digest that versions without the expected response stored.
    let plain = Profile::from_record(&json!({"key": "k", "data": webhook("eth0", "ipv4", 0)})).unwrap();
    assert_eq!(plain.target(&Credentials::default()), "34407d34dd662004");
}

#[test]
fn a_profile_changed_while_its_job_runs_is_updated_after_it() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let profile = |host: &str| {
        json!({
            "provider": "webhook",
            "source_mode": "interface",
            "interface": "eth0",
            "interval_seconds": 0,
            "webhook_url": format!("https://{host}.example.test/update?ip={{ip}}")
        })
    };
    let jobs = || std::mem::take(&mut *env.dispatched.lock().unwrap());

    let mut h = env.harness();
    env.fake.put_record("profiles", "busy", profile("old"), true);
    h.reconcile().unwrap();
    let first = jobs();
    assert_eq!(first.len(), 1);
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": first[0].2})).unwrap();

    env.fake.put_record("profiles", "busy", profile("new"), true);
    h.reconcile().unwrap();
    assert!(jobs().is_empty(), "one job at a time");
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    let second = jobs();
    assert_eq!(second.len(), 1);
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": second[0].2})).unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    assert!(env.fake.timer(EVENT_TIMER).is_none(), "up to date");
    let urls: Vec<String> = env.http_requests.lock().unwrap().iter().map(|req| req["url"].as_str().unwrap().to_string()).collect();
    assert_eq!(urls, ["https://old.example.test/update?ip=9.9.9.9", "https://new.example.test/update?ip=9.9.9.9"]);
}

pub(crate) fn webhook(interface: &str, ip_version: &str, interval_seconds: u64) -> Value {
    json!({
        "provider": "webhook",
        "source_mode": "interface",
        "interface": interface,
        "ip_version": ip_version,
        "interval_seconds": interval_seconds,
        "webhook_url": "https://hook.example.test/update?ip={ip}"
    })
}

#[test]
fn an_address_that_changes_while_a_job_runs_is_updated_after_it() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let jobs = || std::mem::take(&mut *env.dispatched.lock().unwrap());
    let mut h = env.harness();
    env.fake.put_record("profiles", "both", webhook("eth0", "both", 0), true);
    h.reconcile().unwrap();
    let first = jobs();
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": first[0].2})).unwrap();

    // The IPv6 address comes a moment after the IPv4 one.
    env.set_link("eth0", &["9.9.9.9/24", "2606:4700::9/64"], true);
    h.reconcile().unwrap();
    assert!(jobs().is_empty(), "one job at a time");
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    let second = jobs();
    assert_eq!(second.len(), 1);
    h.reconcile().unwrap();
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": second[0].2})).unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    assert_eq!(env.fake.data("status", "both")["last_ipv6"], "2606:4700::9");
    assert!(env.fake.timer(EVENT_TIMER).is_none(), "the second job had both addresses");

    // Away and back again: the job sends the address in between.
    env.set_link("eth0", &["9.9.9.8/24", "2606:4700::9/64"], true);
    h.reconcile().unwrap();
    let third = jobs();
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": third[0].2})).unwrap();
    env.set_link("eth0", &["9.9.9.9/24", "2606:4700::9/64"], true);
    h.reconcile().unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    let fourth = jobs();
    assert_eq!(fourth.len(), 1);
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": fourth[0].2})).unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    assert_eq!(env.fake.data("status", "both")["last_ipv4"], "9.9.9.9");
}

/// Reconciles come for other reasons too, such as another profile's interval.
#[test]
fn a_failed_address_waits_for_its_retry() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 403, "body_text": "no"})));
    let sent = || std::mem::take(&mut *env.http_requests.lock().unwrap()).len();
    let mut h = env.harness();
    env.fake.put_record("profiles", "refused", webhook("eth0", "ipv4", 300), true);
    h.reconcile().unwrap();
    assert_eq!(sent(), 1);
    h.reconcile().unwrap();
    assert_eq!(sent(), 0, "tried a moment ago");
    env.set_link("eth0", &["9.9.9.8/24"], true);
    h.reconcile().unwrap();
    assert_eq!(sent(), 1, "a new address does not wait");
    env.fake.advance_ms(40_000);
    h.reconcile().unwrap();
    assert_eq!(sent(), 1, "the retry is due");
    h = env.harness();
    h.reconcile().unwrap();
    assert_eq!(sent(), 0, "a new instance waits for it too");

    // A router without a battery starts in the past until it has the time.
    CLOCK_SHIFT_MS.with(|c| c.set(10 * 86_400_000));
    h.action("trigger_update", json!({"key": "refused", "force": true})).unwrap();
    assert_eq!(sent(), 1);
    CLOCK_SHIFT_MS.with(|c| c.set(0));
    env.harness().reconcile().unwrap();
    assert_eq!(sent(), 1, "a retry in ten days is one of another clock");
}

/// The host makes a new instance for the next event when it lost the process.
#[test]
fn a_new_instance_does_not_miss_the_event_it_was_made_for() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let sent = || std::mem::take(&mut *env.http_requests.lock().unwrap()).len();
    env.fake.put_record("profiles", "wh", webhook("eth0", "ipv4", 0), true);
    env.harness().reconcile().unwrap();
    assert_eq!(sent(), 1);

    let mut h = env.harness();
    env.set_link("eth0", &["9.9.9.8/24"], true);
    h.emit("net.addr", json!({"operation": "add", "interface": "eth0", "cidr": "9.9.9.8/24"})).unwrap();
    h.fire_timer(EVENT_TIMER).unwrap();
    assert_eq!(sent(), 1);
    h.emit("net.addr", json!({"operation": "add", "interface": "eth7", "cidr": "9.9.9.7/24"})).unwrap();
    assert!(env.fake.timer(EVENT_TIMER).is_none(), "it knows now what to watch");
}

#[test]
fn a_running_job_is_not_checked_on_again_and_again() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let jobs = || std::mem::take(&mut *env.dispatched.lock().unwrap());
    let delay = || env.fake.timer(PERIODIC_TIMER).unwrap()["delay_ms"].as_u64().unwrap();
    let mut h = env.harness();
    env.fake.put_record("profiles", "wh", webhook("eth0", "ipv4", 300), true);
    h.reconcile().unwrap();
    let first = jobs();
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": first[0].2})).unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    assert!((290_000..=300_000).contains(&delay()), "{}", delay());

    env.fake.advance_ms(300_000);
    env.set_link("eth0", &["9.9.9.8/24"], true);
    for started in [1, 0] {
        h.fire_timer(PERIODIC_TIMER).unwrap();
        assert_eq!(jobs().len(), started);
        assert!((290_000..=300_000).contains(&delay()), "{}", delay());
    }

    // The instance that started a job may be gone when the watchdog fires.
    let mut fresh = env.harness();
    fresh.fire_timer(WATCHDOG_TIMER).unwrap();
    assert_eq!(jobs().len(), 1);
}

/// It can wait in the host's queue while the next job starts.
#[test]
fn the_watchdog_of_a_job_that_ended_does_not_stop_the_next_one() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let jobs = || std::mem::take(&mut *env.dispatched.lock().unwrap());
    for key in ["a", "b"] {
        env.fake.put_record("profiles", key, webhook("eth0", "ipv4", 0), true);
    }
    let mut h = env.harness();
    h.reconcile().unwrap();
    let late = env.fake.timer(WATCHDOG_TIMER).unwrap();
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": jobs()[0].2})).unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    assert_eq!(jobs()[0].2["key"], "b");
    h.run(MsgKind::Timer, "onTimer", json!({"timer": late})).unwrap();
    assert_eq!(env.fake.data("status", "b")["state"], "running");
    h.action("trigger_update", json!({"key": "b"})).unwrap();
    assert!(env.http_requests.lock().unwrap().len() == 1, "one update at a time");

    h.fire_timer(WATCHDOG_TIMER).unwrap();
    let status = env.fake.data("status", "b");
    assert!(status["last_error"].as_str().unwrap().contains("timed out"), "{status}");
}

#[test]
fn a_retry_waits_from_the_end_of_the_failed_job() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| {
        CLOCK_SHIFT_MS.with(|c| c.set(16_000));
        Err("i/o timeout".into())
    });
    let jobs = || std::mem::take(&mut *env.dispatched.lock().unwrap());
    let mut h = env.harness();
    env.fake.put_record("profiles", "wh", webhook("eth0", "ipv4", 0), true);
    h.reconcile().unwrap();
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": jobs()[0].2})).unwrap();
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    assert_eq!(env.fake.data("status", "wh")["state"], "error");
    let delay = env.fake.timer(PERIODIC_TIMER).unwrap()["delay_ms"].as_u64().unwrap();
    assert!((14_000..=15_000).contains(&delay), "{delay}");
    CLOCK_SHIFT_MS.with(|c| c.set(0));
}

/// The host stops a plugin whose handler takes 20 s.
#[test]
fn requests_without_an_answer_leave_time_to_report_it() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24", "2606:4700::9/64"], true);
    let timeouts = Arc::new(Mutex::new(Vec::new()));
    let (log, clock) = (timeouts.clone(), env.fake.clone());
    env.set_http(move |req| {
        let timeout = req["timeout_ms"].as_u64().unwrap();
        log.lock().unwrap().push(timeout);
        clock.advance_ms(timeout);
        Err("i/o timeout".into())
    });
    let mut h = env.harness();
    // In tenths of a second: the test's own time counts too.
    let asked = || std::mem::take(&mut *timeouts.lock().unwrap()).iter().map(|ms| ms.div_ceil(100)).collect::<Vec<u64>>();
    env.fake.put_record("profiles", "dead", webhook("eth0", "both", 300), true);
    h.reconcile().unwrap();
    assert_eq!(asked(), [100, 60]);
    assert_eq!(env.fake.data("status", "dead")["last_error"], "ipv4: i/o timeout; ipv6: i/o timeout");

    // A handler that waited for this one has only the rest of its time.
    for left in [vec![40], vec![]] {
        h.action("trigger_update", json!({"key": "dead", "force": true})).unwrap();
        assert_eq!(asked(), left);
    }

    // Finding the address counts too. After a pause there is time again.
    env.fake.advance_ms(1_000);
    let mut data = webhook("eth0", "both", 300);
    data["source_mode"] = json!("http");
    env.fake.put_record("profiles", "dead", data.clone(), true);
    for key in ["dead2", "dead3"] {
        data["ip_check_url_v4"] = json!(format!("https://{key}.example.test/4"));
        data["ip_check_url_v6"] = json!(format!("https://{key}.example.test/6"));
        env.fake.put_record("profiles", key, data.clone(), true);
    }
    h.reconcile().unwrap();
    assert_eq!(asked(), [50, 50, 50, 10]);
    let status = env.fake.data("status", "dead3");
    assert_eq!(status["state"], "waiting_ip");
    assert!(status["last_error"].as_str().unwrap().contains("no time left for this request"), "{status}");

    // The next pass follows at once and is for those that had no time.
    let delay = env.fake.timer(PERIODIC_TIMER).unwrap()["delay_ms"].as_u64().unwrap();
    assert!((900..=1_000).contains(&delay), "{delay}");
    env.fake.advance_ms(1_000);
    h.fire_timer(PERIODIC_TIMER).unwrap();
    assert_eq!(asked(), [50, 50, 50, 10]);
    let error = h.query("status", json!({}))["profiles"][2]["last_error"].to_string();
    assert!(error.contains("IPv4 check failed: i/o timeout"), "{error}");
}

/// Versions before 0.1.5 did not note what an address was sent to.
#[test]
fn a_state_without_a_target_proves_no_address() {
    let env = TestEnv::new(false);
    env.set_link("eth0", &["9.9.9.9/24"], true);
    env.set_http(|_req| Ok(json!({"status_code": 200, "body_text": "ok"})));
    let sent = || std::mem::take(&mut *env.http_requests.lock().unwrap()).iter().map(|req| req["url"].as_str().unwrap().to_string()).collect::<Vec<_>>();
    env.fake.put_record("profiles", "old", webhook("eth0", "both", 0), true);
    env.fake.host().kv_set("ddns_state_old", &json!({"state": "synced", "last_ipv4": "9.9.9.9", "last_ipv6": "2606:4700::9"})).unwrap();
    let mut h = env.harness();
    h.reconcile().unwrap();
    assert_eq!(sent(), ["https://hook.example.test/update?ip=9.9.9.9"]);
    env.set_link("eth0", &["9.9.9.9/24", "2606:4700::9/64"], true);
    h.reconcile().unwrap();
    assert_eq!(sent(), ["https://hook.example.test/update?ip=2606%3A4700%3A%3A9"]);
}

#[test]
fn webhook_renders_templates_redacts_errors_and_respects_readonly_mode() {
    let env = TestEnv::new(false);
    env.set_link("eth2", &["10.20.30.40/24"], true);
    env.set_http(|req| {
        let url = req["url"].as_str().unwrap_or("");
        assert!(url.contains("ip=10.20.30.40"));
        assert!(url.contains("token=tok-secret-99"));
        assert_eq!(req["headers"]["X-Api-Key"], "hdr-secret-88");
        Ok(json!({"status_code": 200, "body_text": "good 10.20.30.40"}))
    });

    let mut h = env.harness();
    env.fake.put_record(
        "profiles",
        "wh1",
        json!({
            "name": "Custom Webhook",
            "provider": "webhook",
            "domain": "home.lan",
            "source_mode": "interface",
            "interface": "eth2",
            "allow_private": true,
            "webhook_url": "https://ddns.example.test/update?host={fqdn}&ip={ip}&token={token}",
            "webhook_method": "GET",
            "webhook_expect": "good"
        }),
        true,
    );
    h.action(
        "set_credentials",
        json!({
            "key": "wh1",
            "auth_header_name": "X-Api-Key",
            "auth_header_value": "hdr-secret-88",
            "secret_token": "tok-secret-99"
        }),
    )
    .unwrap();
    assert_eq!(env.fake.data("status", "wh1")["state"], "synced");

    // Read-only mode: write actions rejected, query actions succeed
    for action in ["set_credentials", "delete_profile", "trigger_update"] {
        let ctx = json!({
            "action": {"id": action, "runtime_update": "runtime_apply"},
            "payload": {"key": "wh1"},
            "request": {"source": "api", "read_only": true}
        });
        assert!(h.run(MsgKind::Action, "onAction", ctx).is_err(), "{action} should fail in read-only mode");
    }
    let ro_test = h
        .run(
            MsgKind::Action,
            "onAction",
            json!({
                "action": {"id": "test_profile", "runtime_update": "runtime_query"},
                "payload": {"key": "wh1"},
                "request": {"source": "api", "read_only": true}
            }),
        )
        .unwrap();
    match ro_test {
        Outcome::Value(v) => assert_eq!(v["ok"], true),
        other => panic!("expected value outcome, got {other:?}"),
    }

    // Error response containing secret must be redacted in status & history
    env.set_http(|_req| Ok(json!({"status_code": 401, "body_text": "bad token tok-secret-99 and hdr-secret-88"})));
    h.action("trigger_update", json!({"key": "wh1", "force": true})).unwrap();
    let st = env.fake.data("status", "wh1");
    assert_eq!(st["state"], "error");
    assert_eq!(st["consecutive_failures"], 1);
    let err_str = st["last_error"].as_str().unwrap();
    assert!(!err_str.contains("tok-secret-99"));
    assert!(!err_str.contains("hdr-secret-88"));
    assert!(err_str.contains("[redacted]"));
    assert!(env.fake.timer(PERIODIC_TIMER).is_some());
}

#[test]
fn async_worker_dispatch_and_delete_cleanup() {
    let env = TestEnv::new(true);
    env.set_link("eth0", &["203.0.113.55/24"], true);
    env.set_http(|req| {
        let url = req["url"].as_str().unwrap_or("");
        if url.contains("api.ipify.org") {
            return Ok(json!({"status_code": 200, "body_text": "1.1.1.9\n"}));
        }
        Ok(json!({"status_code": 200, "body_text": "ok"}))
    });

    let mut h = env.harness();
    env.fake.put_record(
        "profiles",
        "async_wh",
        json!({
            "name": "Async Webhook",
            "provider": "webhook",
            "source_mode": "http",
            "interface": "eth0",
            "webhook_url": "https://hook.example.test/ping?ip={ip}",
            "webhook_method": "POST"
        }),
        true,
    );
    h.reconcile().unwrap();
    assert_eq!(env.fake.data("status", "async_wh")["state"], "running");
    assert!(env.fake.timer(WATCHDOG_TIMER).is_some());
    let jobs = env.dispatched.lock().unwrap().clone();
    assert_eq!(jobs.len(), 1);
    assert_eq!(jobs[0].1, SYNC_WORK_HANDLER);

    // Run worker handler and collect result through WORK_DONE_TIMER
    h.run(MsgKind::Event, SYNC_WORK_HANDLER, json!({"payload": jobs[0].2})).unwrap();
    assert!(env.fake.timer(WORK_DONE_TIMER).is_some());
    h.fire_timer(WORK_DONE_TIMER).unwrap();
    assert!(env.fake.timer(WATCHDOG_TIMER).is_none());
    assert_eq!(env.fake.data("status", "async_wh")["state"], "synced");
    assert_eq!(env.fake.data("status", "async_wh")["last_ipv4"], "1.1.1.9");

    // Status and interfaces query actions
    let status_out = h.query("status", json!({}));
    assert_eq!(status_out["summary"]["total"], 1);
    assert_eq!(status_out["summary"]["synced"], 1);
    assert!(!status_out["history"].as_array().unwrap().is_empty());

    let ifaces = h.query("interfaces", json!({}));
    assert_eq!(ifaces["interfaces"].as_array().unwrap().len(), 1);

    // Delete cleans profile, status, kv state and secret
    h.action("delete_profile", json!({"key": "async_wh"})).unwrap();
    assert!(env.fake.record("profiles", "async_wh").is_none());
    assert!(env.fake.record("status", "async_wh").is_none());
    assert!(!env.secrets.lock().unwrap().contains_key("cred_async_wh"));

    // Deactivate clears all timers
    h.deactivate().unwrap();
    assert!(env.fake.timers().is_empty());
    CLOCK_SHIFT_MS.with(|c| c.set(0));
}

#[test]
fn manifest_grants_every_host_method_called_by_plugin() {
    let manifest: Value = serde_json::from_str(&std::fs::read_to_string(MANIFEST).unwrap()).unwrap();
    let perms: Vec<String> = manifest["control"]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect();
    for needed in ["crypto", "event", "kv", "net.admin", "net.http", "plugin.register", "plugin.resource", "resource", "secret", "timer", "ui", "worker"] {
        assert!(perms.iter().any(|p| p == needed), "missing manifest permission {needed}");
    }
}
