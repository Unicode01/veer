//! Ports of plugin_control_client_test.go. The broker tests serve HTTP,
//! HTTPS (a test CA and server certificate in
//! tests/fixtures/plugin_control_client, embedded) and DNS from threads on
//! the loopback, as Go's httptest servers did.
//! TestNormalizePluginControlHTTPAndDNSPermissions,
//! TestPluginControlNetEndpointPolicyScopesHostCIDRAndPort and
//! TestNormalizePluginNetEndpointScopes test 3c-1's and 3c-3's code and are
//! ported with them.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, Mutex};

use super::pending::{PluginControlSocketConn, PluginControlSocketOpenRequest, PluginControlSocketTransport};
use super::*;
use crate::model::Config;
use crate::plugin_control_runtime::test_support::{load_test_plugin_by_id, new_test_runtime, open_test_db, plugins_enabled_test_config, write_plugin_control_script, write_test_plugin, TempDir};

const TEST_CA: &str = include_str!("../../tests/fixtures/plugin_control_client/test-ca.pem");
const TEST_SERVER_CHAIN: &str = include_str!("../../tests/fixtures/plugin_control_client/test-server-chain.pem");
const TEST_SERVER_KEY: &str = include_str!("../../tests/fixtures/plugin_control_client/test-server-key.pem");

/// Go `pluginControlNetworkBrokerTest`: records requests, answers canned
/// responses.
#[derive(Default)]
struct TestBroker {
    http_requests: Mutex<Vec<PluginControlHTTPRequest>>,
    dns_requests: Mutex<Vec<PluginControlDNSRequest>>,
    http_response: PluginControlHTTPResponse,
    dns_response: PluginControlDNSResponse,
}

impl PluginControlNetworkBroker for TestBroker {
    fn http_request(&self, req: PluginControlHTTPRequest) -> Result<PluginControlHTTPResponse> {
        self.http_requests.lock().unwrap().push(req);
        Ok(self.http_response.clone())
    }

    fn dns_lookup(&self, req: PluginControlDNSRequest) -> Result<PluginControlDNSResponse> {
        self.dns_requests.lock().unwrap().push(req);
        Ok(self.dns_response.clone())
    }
}

/// Go `pluginControlDirectNetworkTestTransport`: plain sockets, recorded.
#[derive(Default)]
struct DirectTransport {
    dials: Mutex<Vec<PluginControlSocketOpenRequest>>,
}

impl PluginControlSocketTransport for DirectTransport {
    fn dial(&self, req: &PluginControlSocketOpenRequest) -> Result<PluginControlSocketConn> {
        self.dials.lock().unwrap().push(req.clone());
        let address = std::net::SocketAddr::new(req.remote_ip.unwrap(), req.remote_port as u16);
        if req.network.starts_with("udp") {
            let socket = UdpSocket::bind("127.0.0.1:0")?;
            socket.connect(address)?;
            return Ok(PluginControlSocketConn::Udp(socket));
        }
        Ok(PluginControlSocketConn::Tcp(TcpStream::connect(address)?))
    }
}

fn policy(prefixes: &[&str]) -> PluginControlNetEndpointPolicy {
    PluginControlNetEndpointPolicy {
        authorized: true,
        any_ip: false,
        prefixes: prefixes.iter().map(|prefix| veer_sys::goip::parse_cidr(prefix).unwrap().1).collect(),
    }
}

fn field<'a>(value: &'a GoValue, name: &str) -> &'a GoValue {
    match value {
        GoValue::Object(map) => map.get(name).unwrap_or_else(|| panic!("missing {name} in {value:?}")),
        other => panic!("not an object: {other:?}"),
    }
}

fn has(value: &GoValue, name: &str) -> bool {
    matches!(value, GoValue::Object(map) if map.contains_key(name))
}

/// Go TestPluginControlHTTPAndDNSUseCapabilityBroker.
#[test]
fn http_and_dns_use_capability_broker() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "client_broker",
        r#"{
  "api_version": "v1",
  "id": "client_broker",
  "name": "Client Broker",
  "version": "1.0.0",
  "kind": "control",
  "actions": [
    {"id": "http", "runtime_update": "runtime_query"},
    {"id": "dns", "runtime_update": "runtime_query"}
  ],
  "control": {
    "main": "control.js",
    "permissions": ["net.dns", "net.http"],
    "net_access": [{
      "interfaces": ["eth0"],
      "operations": ["dns", "http"],
      "remote_hosts": ["*.example.test", "_service._tcp.example.test"],
      "remote_cidrs": ["192.0.2.0/24"],
      "remote_ports": [443, 5353]
    }]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "client_broker",
        r#"
exports.onAction = function (ctx) {
  if (ctx.action.id === "http") {
    return net.http.request({
      interface: "eth0",
      url: "https://api.example.test/v1/status",
      method: "POST",
      headers: {"Content-Type": "application/json"},
      body_text: "{\"ok\":true}",
      source_ip: "192.0.2.10",
      resolver_ip: "192.0.2.53",
      resolver_port: 5353,
      dns_transport: "tcp",
      timeout_ms: 1250,
      max_response_bytes: 1024,
      follow_redirects: true,
      max_redirects: 2,
      server_name: "api.example.test"
    });
  }
  return net.dns.lookup({
    interface: "eth0",
    name: "_service._tcp.example.test",
    type: "srv",
    service: "service",
    protocol: "tcp",
    resolver_ip: "192.0.2.53",
    resolver_port: 5353,
    transport: "tcp",
    timeout_ms: 750
  });
};
"#,
    );
    let broker = Arc::new(TestBroker {
        http_response: PluginControlHTTPResponse {
            status_code: 201,
            status: "201 Created".into(),
            headers: [("Content-Type".to_string(), vec!["application/json".to_string()])].into_iter().collect(),
            body: br#"{"created":true}"#.to_vec(),
            final_url: "https://api.example.test/v1/status".into(),
            ..Default::default()
        },
        dns_response: PluginControlDNSResponse {
            name: "_service._tcp.example.test".into(),
            record_type: "srv".into(),
            records: vec![GoValue::Object(
                [
                    ("target".to_string(), GoValue::String("backend.example.test.".into())),
                    ("port".to_string(), GoValue::Uint(8443)),
                    ("priority".to_string(), GoValue::Uint(10)),
                    ("weight".to_string(), GoValue::Uint(20)),
                ]
                .into_iter()
                .collect(),
            )],
            ..Default::default()
        },
        ..Default::default()
    });
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let rt = new_test_runtime(&db, &cfg);
    *rt.ext.network_broker.lock() = Some(broker.clone());
    let plugin = load_test_plugin_by_id(&cfg, "client_broker");
    let action = |id: &str| plugin.actions.iter().find(|action| action.id == id).cloned().unwrap();

    let value = rt.query_action(&plugin, &action("http"), b"{}").unwrap_or_else(|err| panic!("QueryPluginAction(http) error = {err:#}"));
    let value: GoValue = veer_gocompat::json::from_slice(&veer_gocompat::json::marshal(&value).unwrap()).unwrap();
    assert_eq!(field(&value, "status_code").sprint(), "201");
    assert_eq!(field(&value, "body_text").sprint(), r#"{"created":true}"#);
    {
        let requests = broker.http_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let req = &requests[0];
        assert!(req.interface == "eth0" && req.method == "POST" && req.url == "https://api.example.test/v1/status" && req.body == br#"{"ok":true}"#, "{req:?}");
        assert_eq!(req.source_ip, Some("192.0.2.10".parse().unwrap()));
        assert_eq!(req.resolver_ip, Some("192.0.2.53".parse().unwrap()));
        assert!(req.resolver_port == 5353 && req.dns_transport == "tcp", "{req:?}");
        assert!(req.timeout == Duration::from_millis(1250) && req.max_response_bytes == 1024 && req.follow_redirects && req.max_redirects == 2, "{req:?}");
        assert!(req.endpoint_policy.allows_ip(Some("192.0.2.80".parse().unwrap())) && !req.endpoint_policy.allows_ip(Some("203.0.113.80".parse().unwrap())));
        assert!(req.resolver_policy.allows_ip(Some("192.0.2.53".parse().unwrap())) && !req.resolver_policy.allows_ip(Some("203.0.113.53".parse().unwrap())));
        assert_eq!(req.headers.get("Content-Type").map(String::as_str), Some("application/json"));
    }

    let value = rt.query_action(&plugin, &action("dns"), b"{}").unwrap_or_else(|err| panic!("QueryPluginAction(dns) error = {err:#}"));
    let value: GoValue = veer_gocompat::json::from_slice(&veer_gocompat::json::marshal(&value).unwrap()).unwrap();
    assert_eq!(field(&value, "name").sprint(), "_service._tcp.example.test");
    assert_eq!(field(&value, "type").sprint(), "srv");
    {
        let requests = broker.dns_requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let req = &requests[0];
        assert!(req.interface == "eth0" && req.name == "_service._tcp.example.test" && req.record_type == "srv" && req.service == "service" && req.protocol == "tcp", "{req:?}");
        assert!(req.resolver_ip == Some("192.0.2.53".parse().unwrap()) && req.resolver_port == 5353 && req.transport == "tcp" && req.timeout == Duration::from_millis(750), "{req:?}");
        assert!(req.endpoint_policy.allows_ip(Some("192.0.2.53".parse().unwrap())) && !req.endpoint_policy.allows_ip(Some("203.0.113.53".parse().unwrap())));
    }
    rt.close_runtime().unwrap();
}

/// Go TestPluginControlHTTPRejectsPermissionScopeAndExtraArguments.
#[test]
fn http_rejects_permission_scope_and_extra_arguments() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "client_denied",
        r#"{
  "api_version": "v1",
  "id": "client_denied",
  "name": "Client Denied",
  "version": "1.0.0",
  "kind": "control",
  "actions": [{"id": "request", "runtime_update": "runtime_query"}],
  "control": {
    "main": "control.js",
    "permissions": ["net.http"],
    "net_access": [{"interfaces": ["eth1"], "operations": ["http"]}]
  }
}"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let rt = new_test_runtime(&db, &cfg);
    let broker = Arc::new(TestBroker::default());
    *rt.ext.network_broker.lock() = Some(broker.clone());
    for (script, want) in [
        (r#"exports.onAction = function () { return net.http.request({interface: "eth0", url: "https://example.test"}); };"#, "net_access operation http on interface eth0 is not declared"),
        (r#"exports.onAction = function () { return net.http.request({interface: "eth1", url: "https://example.test"}, {}); };"#, "net.http.request requires exactly one request object"),
        (
            r#"exports.onAction = function () { return net.http.request({interface: "eth1", url: "https://example.test", resolver_ip: "192.0.2.53"}); };"#,
            "permission net.dns is required",
        ),
    ] {
        write_plugin_control_script(&dir.0, "client_denied", script);
        let plugin = load_test_plugin_by_id(&cfg, "client_denied");
        let err = rt.query_action(&plugin, &plugin.actions[0], b"{}").unwrap_err();
        assert!(format!("{err:#}").contains(want), "error = {err:#}, want {want}");
        assert!(broker.http_requests.lock().unwrap().is_empty(), "a denied call reached the broker");
    }
    rt.close_runtime().unwrap();
}

/// `url` and the DNS `name` are checked against their own limits (4096 and
/// 253 bytes plus a root dot), not the 64-byte identifier limit: a control
/// API URL with a percent-encoded Chinese/Emoji node name, a subscription
/// link and a long domain name reach the broker; values over the limits
/// are refused with the limit in the message.
#[test]
fn http_and_dns_take_long_urls_and_names() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "client_long",
        r#"{
  "api_version": "v1",
  "id": "client_long",
  "name": "Client Long",
  "version": "1.0.0",
  "kind": "control",
  "actions": [
    {"id": "http", "runtime_update": "runtime_query", "max_payload_bytes": 65536},
    {"id": "dns", "runtime_update": "runtime_query", "max_payload_bytes": 65536}
  ],
  "control": {
    "main": "control.js",
    "permissions": ["net.dns", "net.http"],
    "net_access": [{"interfaces": ["eth0"], "operations": ["dns", "http"], "remote_hosts": ["*.example.test"], "remote_ports": [53, 443, 9090]}]
  }
}"#,
    );
    write_plugin_control_script(
        &dir.0,
        "client_long",
        r#"
exports.onAction = function (ctx) {
  if (ctx.action.id === "http") return net.http.request({interface: "eth0", url: ctx.payload.url});
  return net.dns.lookup({interface: "eth0", name: ctx.payload.name, type: "a"});
};
"#,
    );
    let broker = Arc::new(TestBroker { http_response: PluginControlHTTPResponse { status_code: 200, status: "200 OK".into(), ..Default::default() }, ..Default::default() });
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let rt = new_test_runtime(&db, &cfg);
    *rt.ext.network_broker.lock() = Some(broker.clone());
    let plugin = load_test_plugin_by_id(&cfg, "client_long");
    let action = |id: &str| plugin.actions.iter().find(|action| action.id == id).cloned().unwrap();
    let run = |id: &str, field: &str, value: &str| rt.query_action(&plugin, &action(id), format!(r#"{{"{field}":"{value}"}}"#).as_bytes());
    let encode = |text: &str| -> String { text.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect() };

    // The live-node lookup of a strategy group named in Chinese and Emoji
    // (vpn_core), and a subscription link.
    let group = encode("🚀 节点选择 | 香港 HK-01 🇭🇰 专线");
    let control = format!("http://ctl.example.test:9090/proxies/{group}");
    let subscription = format!("https://sub.example.test/api/v1/client/subscribe?token={}&flag=clash&name={group}", "0123456789abcdef".repeat(4));
    for url in [&control, &subscription] {
        assert!(url.len() > 100, "{} bytes: not past the old limit", url.len());
        run("http", "url", url).unwrap_or_else(|err| panic!("net.http.request({} bytes) error = {err:#}", url.len()));
        assert_eq!(&broker.http_requests.lock().unwrap().last().unwrap().url, url);
    }
    // Up to the URL limit; one byte more is refused before the broker.
    let path = "a".repeat(PLUGIN_CONTROL_HTTP_MAX_URL_BYTES - "https://sub.example.test/".len());
    let longest = format!("https://sub.example.test/{path}");
    run("http", "url", &longest).unwrap_or_else(|err| panic!("net.http.request(4096 bytes) error = {err:#}"));
    let calls = broker.http_requests.lock().unwrap().len();
    let err = run("http", "url", &format!("{longest}a")).unwrap_err();
    assert!(format!("{err:#}").contains("url exceeds 4096 bytes"), "{err:#}");
    assert_eq!(broker.http_requests.lock().unwrap().len(), calls, "an over-long URL reached the broker");

    // A 252-byte name (four 59-byte labels), the same with a root dot and a
    // 63-byte label.
    let labels: Vec<String> = ["a", "b", "c", "d"].iter().map(|c| c.repeat(59)).collect();
    let name = format!("{}.example.test", labels.join("."));
    assert_eq!(name.len(), 252);
    let label63 = format!("{}.example.test", "x".repeat(63));
    for (value, want) in [(name.clone(), name.clone()), (format!("{name}."), name.clone()), (label63.clone(), label63.clone())] {
        run("dns", "name", &value).unwrap_or_else(|err| panic!("net.dns.lookup({} bytes) error = {err:#}", value.len()));
        assert_eq!(broker.dns_requests.lock().unwrap().last().unwrap().name, want);
    }
    // Past 253 bytes, past the field limit, and a 64-byte label.
    let calls = broker.dns_requests.lock().unwrap().len();
    for (value, want) in [
        (format!("aa{name}"), "DNS name is invalid"),
        (format!("{}.{name}", "e".repeat(40)), "name exceeds 254 bytes"),
        (format!("{}.example.test", "x".repeat(64)), "DNS name is invalid"),
    ] {
        let err = run("dns", "name", &value).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{} bytes: error = {err:#}, want {want}", value.len());
    }
    assert_eq!(broker.dns_requests.lock().unwrap().len(), calls, "an invalid name reached the broker");
    rt.close_runtime().unwrap();
}

/// Go TestDefaultPluginControlNetworkBrokerRequiresEndpointPolicy.
#[test]
fn default_broker_requires_endpoint_policy() {
    let broker = new_plugin_control_network_broker(Some(super::pending::new_plugin_control_socket_transport()));
    let err = broker.http_request(PluginControlHTTPRequest { url: "https://example.test".into(), timeout: Duration::from_secs(1), ..Default::default() }).unwrap_err();
    assert!(format!("{err:#}").contains("endpoint policy is required"), "{err:#}");
    let err = broker
        .dns_lookup(PluginControlDNSRequest { name: "example.test".into(), record_type: "a".into(), timeout: Duration::from_secs(1), ..Default::default() })
        .unwrap_err();
    assert!(format!("{err:#}").contains("endpoint policy is required"), "{err:#}");
}

fn test_server_config() -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(TEST_SERVER_CHAIN.as_bytes()).map(|cert| cert.unwrap()).collect();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY.as_bytes()).unwrap();
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap(),
    )
}

/// A one-request-per-connection HTTP/1.1 server on the loopback: `handler`
/// gets the request path and returns the raw response.
fn serve_http(handler: impl Fn(&str, u16) -> String + Send + Sync + 'static, tls: bool) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = Arc::new(handler);
    let tls_config = tls.then(test_server_config);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let handler = handler.clone();
            let tls_config = tls_config.clone();
            std::thread::spawn(move || {
                let respond = |io: &mut dyn ReadWrite| {
                    let mut reader = BufReader::new(ReadHalf(io));
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        return;
                    }
                    let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
                    loop {
                        let mut header = String::new();
                        if reader.read_line(&mut header).unwrap_or(0) == 0 || header == "\r\n" {
                            break;
                        }
                    }
                    let response = handler(&path, port);
                    drop(reader);
                    let _ = io.write_all(response.as_bytes());
                    let _ = io.flush();
                };
                match tls_config {
                    Some(config) => {
                        let Ok(connection) = rustls::ServerConnection::new(config) else { return };
                        let mut tls = rustls::StreamOwned::new(connection, stream);
                        respond(&mut tls);
                        tls.conn.send_close_notify();
                        let _ = tls.flush();
                    }
                    None => {
                        let mut stream = stream;
                        respond(&mut stream);
                    }
                }
            });
        }
    });
    port
}

trait ReadWrite: Read + Write {}
impl<T: Read + Write> ReadWrite for T {}

struct ReadHalf<'a>(&'a mut dyn ReadWrite);

impl Read for ReadHalf<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

fn ok_response(body: &str, extra: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len())
}

/// Go TestDefaultPluginControlNetworkBrokerHTTPAndTLS.
#[test]
fn default_broker_http_and_tls() {
    let other = serve_http(|_, _| ok_response("wrong origin", ""), false);
    let server = serve_http(
        move |path, _| match path {
            "/redirect" => "HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
            "/cross-origin" => format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{other}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            _ => ok_response("broker-ok", "X-Test: bounded\r\n"),
        },
        false,
    );
    let transport = Arc::new(DirectTransport::default());
    let broker = new_plugin_control_network_broker(Some(transport.clone()));
    let mut request = PluginControlHTTPRequest {
        url: format!("http://127.0.0.1:{server}/redirect"),
        interface: "test0".into(),
        timeout: Duration::from_secs(2),
        follow_redirects: true,
        max_redirects: 2,
        endpoint_policy: policy(&["127.0.0.1/32"]),
        ..Default::default()
    };
    let response = broker.http_request(request.clone()).unwrap_or_else(|err| panic!("HTTPRequest() error = {err:#}"));
    assert!(response.status_code == 200 && response.body == b"broker-ok" && response.final_url.ends_with("/ok"), "{response:?}");
    assert_eq!(response.headers.get("X-Test").map(|values| values[0].as_str()), Some("bounded"));
    assert_eq!(response.status, "200 OK");

    request.url = format!("http://127.0.0.1:{server}/cross-origin");
    let err = broker.http_request(request.clone()).unwrap_err();
    assert!(format!("{err:#}").contains("cross-origin"), "{err:#}");
    assert!(format!("{err:#}").starts_with(&format!("Get \"http://127.0.0.1:{other}/\": ")), "{err:#}");

    let tls_server = serve_http(|_, _| ok_response("tls-ok", ""), true);
    request.url = format!("https://127.0.0.1:{tls_server}");
    request.ca_pem = TEST_CA.as_bytes().to_vec();
    request.follow_redirects = false;
    let response = broker.http_request(request.clone()).unwrap_or_else(|err| panic!("HTTPS request with private CA error = {err:#}"));
    assert_eq!(response.body, b"tls-ok");
    request.ca_pem.clear();
    assert!(broker.http_request(request.clone()).is_err(), "HTTPS request without trusted CA unexpectedly succeeded");

    let dials = transport.dials.lock().unwrap();
    assert!(dials.len() >= 4, "network dials = {}", dials.len());
    assert!(dials.iter().all(|dial| dial.interface == "test0"), "{dials:?}");
}

/// Bodies up to 8 MiB when the result carries one copy of them; the default
/// stays 4 MiB, and a larger body than asked for is an error, not a
/// truncated body.
#[test]
fn default_broker_http_large_bodies() {
    let big = "a".repeat(6 << 20);
    let served = big.clone();
    let server = serve_http(move |path, _| if path == "/big" { ok_response(&served, "") } else { ok_response(&"b".repeat((4 << 20) + 1), "") }, false);
    let transport = Arc::new(DirectTransport::default());
    let broker = new_plugin_control_network_broker(Some(transport));
    let mut request = PluginControlHTTPRequest {
        url: format!("http://127.0.0.1:{server}/big"),
        interface: "test0".into(),
        timeout: Duration::from_secs(10),
        max_response_bytes: PLUGIN_CONTROL_HTTP_MAX_RESPONSE_BYTES,
        response_body: "text".into(),
        endpoint_policy: policy(&["127.0.0.1/32"]),
        ..Default::default()
    };
    let response = broker.http_request(request.clone()).unwrap_or_else(|err| panic!("8 MiB text request error = {err:#}"));
    assert!(response.body.len() == big.len() && response.body == big.as_bytes());
    let value = plugin_control_http_response_object_for(&response, "text").unwrap();
    assert_eq!(field(&value, "body_text").sprint().len(), 6 << 20);
    assert!(!has(&value, "body_hex"), "text result carries body_hex");

    request.max_response_bytes = (6 << 20) - 1;
    let err = broker.http_request(request.clone()).unwrap_err();
    assert!(format!("{err:#}").contains(&format!("HTTP response body exceeds {} bytes", (6 << 20) - 1)), "{err:#}");

    request.url = format!("http://127.0.0.1:{server}/default");
    request.max_response_bytes = 0;
    request.response_body.clear();
    let err = broker.http_request(request.clone()).unwrap_err();
    assert!(format!("{err:#}").contains("HTTP response body exceeds 4194304 bytes"), "{err:#}");
}

#[test]
fn http_response_body_choices() {
    let response = PluginControlHTTPResponse { status_code: 200, status: "200 OK".into(), body: b"ok\n".to_vec(), ..Default::default() };
    let both = plugin_control_http_response_object_for(&response, "both").unwrap();
    assert!(field(&both, "body_text").sprint() == "ok\n" && field(&both, "body_hex").sprint() == "6f6b0a" && field(&both, "bytes").sprint() == "3");
    assert_eq!(veer_gocompat::json::marshal(&both).unwrap(), veer_gocompat::json::marshal(&plugin_control_http_response_object(&response)).unwrap());
    let text = plugin_control_http_response_object_for(&response, "text").unwrap();
    assert!(field(&text, "body_text").sprint() == "ok\n" && !has(&text, "body_hex"));
    let hex = plugin_control_http_response_object_for(&response, "hex").unwrap();
    assert!(field(&hex, "body_hex").sprint() == "6f6b0a" && !has(&hex, "body_text") && field(&hex, "bytes").sprint() == "3");

    let binary = PluginControlHTTPResponse { body: vec![0xff, 0x00, 0x7f], ..Default::default() };
    let err = plugin_control_http_response_object_for(&binary, "text").unwrap_err();
    assert!(format!("{err:#}").contains("not UTF-8 text; ask for response_body hex"), "{err:#}");
    let both = plugin_control_http_response_object_for(&binary, "both").unwrap();
    assert!(field(&both, "body_hex").sprint() == "ff007f" && !has(&both, "body_text"));
    assert_eq!(hex_string(&(0..=255u8).collect::<Vec<_>>()), (0..=255u8).map(|b| format!("{b:02x}")).collect::<String>());
}

/// The request head on the wire: header names in Go's canonical case
/// (phase 5e found hyper's lowercase), the default User-Agent and
/// Connection: close; gzip is not asked for (the module's deviation).
#[test]
fn default_broker_http_writes_canonical_header_names() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            head.push(line.trim_end().to_string());
        }
        let mut stream = stream;
        stream.write_all(ok_response("ok", "").as_bytes()).unwrap();
        head
    });
    let broker = new_plugin_control_network_broker(Some(Arc::new(DirectTransport::default())));
    let response = broker
        .http_request(PluginControlHTTPRequest {
            url: format!("http://127.0.0.1:{port}/health"),
            interface: "test0".into(),
            headers: [("x-probe-id".to_string(), "7".to_string())].into_iter().collect(),
            timeout: Duration::from_secs(2),
            endpoint_policy: policy(&["127.0.0.1/32"]),
            ..Default::default()
        })
        .unwrap_or_else(|err| panic!("HTTPRequest() error = {err:#}"));
    assert_eq!(response.body, b"ok");
    let head = server.join().unwrap();
    assert_eq!(head[0], "GET /health HTTP/1.1");
    let names: Vec<&str> = head[1..].iter().map(|line| line.split(':').next().unwrap()).collect();
    assert_eq!(names, ["Host", "X-Probe-Id", "User-Agent", "Connection"], "{head:?}");
    assert!(head.contains(&format!("Host: 127.0.0.1:{port}")), "{head:?}");
    assert!(head.contains(&"User-Agent: Go-http-client/1.1".to_string()), "{head:?}");
    assert!(head.contains(&"Connection: close".to_string()), "{head:?}");
}

/// Go TestDefaultPluginControlNetworkBrokerDNSLookup.
#[test]
fn default_broker_dns_lookup() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, client) = socket.recv_from(&mut buf).unwrap();
        let query = &buf[..n];
        // The question ends after the name, type and class.
        let mut off = 12;
        while query[off] != 0 {
            off += 1 + query[off] as usize;
        }
        let question = &query[12..off + 5];
        let mut reply = Vec::new();
        reply.extend_from_slice(&query[..2]);
        reply.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        reply.extend_from_slice(question);
        reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 55]);
        socket.send_to(&reply, client).unwrap();
    });
    let transport = Arc::new(DirectTransport::default());
    let broker = new_plugin_control_network_broker(Some(transport.clone()));
    let response = broker
        .dns_lookup(PluginControlDNSRequest {
            name: "example.test".into(),
            record_type: "a".into(),
            interface: "test0".into(),
            resolver_ip: Some("127.0.0.1".parse().unwrap()),
            resolver_port: port as i64,
            transport: "udp".into(),
            timeout: Duration::from_secs(2),
            endpoint_policy: policy(&["127.0.0.1/32"]),
            ..Default::default()
        })
        .unwrap_or_else(|err| panic!("DNSLookup() error = {err:#}"));
    assert_eq!(response.records.len(), 1);
    assert_eq!(response.records[0].sprint(), "192.0.2.55");
    server.join().unwrap();
    let dials = transport.dials.lock().unwrap();
    assert!(dials.len() == 1 && dials[0].interface == "test0" && dials[0].remote_port == port as i64, "{dials:?}");
}

/// Go TestValidatePluginControlClientRequests.
#[test]
fn validate_plugin_control_client_requests() {
    let mut http = PluginControlHTTPRequest {
        url: "https://example.test/path".into(),
        timeout: Duration::from_secs(1),
        max_response_bytes: 1024,
        headers: [("Accept".to_string(), "application/json".to_string())].into_iter().collect(),
        endpoint_policy: PluginControlNetEndpointPolicy { authorized: true, any_ip: true, prefixes: Vec::new() },
        ..Default::default()
    };
    let parsed = validate_plugin_control_http_request(&mut http).unwrap();
    assert!(parsed.hostname() == "example.test" && http.method == "GET" && http.dns_transport == "udp", "{http:?}");

    let mut invalid = http.clone();
    invalid.headers = [("Host".to_string(), "attacker.test".to_string())].into_iter().collect();
    assert!(format!("{:#}", validate_plugin_control_http_request(&mut invalid).unwrap_err()).contains("reserved"));
    let mut userinfo = http.clone();
    userinfo.url = "https://user:pass@example.test/".into();
    assert!(format!("{:#}", validate_plugin_control_http_request(&mut userinfo).unwrap_err()).contains("userinfo"));

    // Body limits: 4 MiB by default, up to 8 MiB with one copy of the body.
    let mut sized = http.clone();
    sized.max_response_bytes = 0;
    validate_plugin_control_http_request(&mut sized).unwrap();
    assert!(sized.max_response_bytes == 4 << 20 && sized.response_body == "both", "{sized:?}");
    for (max, body, want) in [
        (4 << 20, "", None),
        ((4 << 20) + 1, "both", Some("HTTP max_response_bytes above 4194304 needs response_body text or hex")),
        (8 << 20, " Text ", None),
        (8 << 20, "hex", None),
        ((8 << 20) + 1, "text", Some("HTTP max_response_bytes must be between 1 and 8388608")),
        (-1, "text", Some("HTTP max_response_bytes must be between 1 and 8388608")),
        (1024, "base64", Some("HTTP response_body must be both, text or hex")),
    ] {
        let mut req = http.clone();
        req.max_response_bytes = max;
        req.response_body = body.into();
        match (validate_plugin_control_http_request(&mut req), want) {
            (Ok(_), None) => assert!(matches!(req.response_body.as_str(), "both" | "text" | "hex"), "{req:?}"),
            (Err(err), Some(want)) => assert_eq!(format!("{err:#}"), want),
            (got, want) => panic!("max {max} body {body:?}: {:?}, want {want:?}", got.map(|_| ())),
        }
    }

    let mut dns = PluginControlDNSRequest {
        name: "Example.TEST.".into(),
        record_type: "AAAA".into(),
        timeout: Duration::from_secs(1),
        endpoint_policy: PluginControlNetEndpointPolicy { authorized: true, any_ip: true, prefixes: Vec::new() },
        ..Default::default()
    };
    validate_plugin_control_dns_request(&mut dns).unwrap();
    assert!(dns.name == "example.test" && dns.record_type == "aaaa" && dns.transport == "udp" && dns.resolver_port == 53, "{dns:?}");
}

#[test]
fn canonical_header_keys_like_go() {
    for (input, want) in [("x-test", "X-Test"), ("content-TYPE", "Content-Type"), ("x_y", "X_y"), ("bad key", "bad key"), ("www-authenticate", "Www-Authenticate")] {
        assert_eq!(canonical_header_key(input), want);
    }
}

/// A DNS server over TCP that answers NXDOMAIN: the lookup fails with Go's
/// "no such host" error naming the original name.
#[test]
fn default_broker_dns_lookup_over_tcp_reports_no_such_host() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        // One connection per name tried (the search list may add more).
        listener.set_nonblocking(false).unwrap();
        let mut answered = 0;
        while answered < 4 {
            let Ok((mut stream, _)) = listener.accept() else { return };
            stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut length = [0u8; 2];
            if stream.read_exact(&mut length).is_err() {
                return;
            }
            let mut query = vec![0u8; u16::from_be_bytes(length) as usize];
            stream.read_exact(&mut query).unwrap();
            let mut off = 12;
            while query[off] != 0 {
                off += 1 + query[off] as usize;
            }
            let mut reply = Vec::new();
            reply.extend_from_slice(&query[..2]);
            reply.extend_from_slice(&[0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0]);
            reply.extend_from_slice(&query[12..off + 5]);
            let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
            framed.extend_from_slice(&reply);
            stream.write_all(&framed).unwrap();
            answered += 1;
        }
    });
    let transport = Arc::new(DirectTransport::default());
    let broker = new_plugin_control_network_broker(Some(transport.clone()));
    let err = broker
        .dns_lookup(PluginControlDNSRequest {
            name: "missing.example.test".into(),
            record_type: "txt".into(),
            interface: "test0".into(),
            resolver_ip: Some("127.0.0.1".parse().unwrap()),
            resolver_port: port as i64,
            transport: "tcp".into(),
            timeout: Duration::from_secs(2),
            endpoint_policy: policy(&["127.0.0.1/32"]),
            ..Default::default()
        })
        .unwrap_err();
    let text = format!("{err:#}");
    assert!(text.starts_with("lookup missing.example.test on ") && text.ends_with(": no such host"), "{text}");
    assert!(transport.dials.lock().unwrap().iter().all(|dial| dial.network == "tcp4"));
    drop(server);
}

/// A UDP DNS server on the loopback that answers every query with
/// `answer(query, qtype)` until it is idle for 3 seconds; returns its port.
fn udp_dns_server(answer: fn(&[u8], u16) -> Vec<u8>) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    socket.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, client)) = socket.recv_from(&mut buf) {
            let query = &buf[..n];
            let mut off = 12;
            while query[off] != 0 {
                off += 1 + query[off] as usize;
            }
            let qtype = u16::from_be_bytes([query[off + 1], query[off + 2]]);
            let _ = socket.send_to(&answer(query, qtype), client);
        }
    });
    port
}

/// The reply header and question of `query` with `flags` and the counts.
fn dns_reply(query: &[u8], flags: [u8; 2], answers: u16, additionals: u16) -> Vec<u8> {
    let mut off = 12;
    while query[off] != 0 {
        off += 1 + query[off] as usize;
    }
    let mut reply = query[..2].to_vec();
    reply.extend_from_slice(&flags);
    reply.extend_from_slice(&[0, 1]);
    reply.extend_from_slice(&answers.to_be_bytes());
    reply.extend_from_slice(&[0, 0]);
    reply.extend_from_slice(&additionals.to_be_bytes());
    reply.extend_from_slice(&query[12..off + 5]);
    reply
}

/// SERVFAIL with an extended DNS error 10 (RRSIGs Missing), as some
/// public resolver sites answer for a zone with broken DNSSEC.
fn servfail_rrsigs_missing(query: &[u8], _: u16) -> Vec<u8> {
    let mut reply = dns_reply(query, [0x81, 0x82], 0, 1);
    let text = b"no RRSIG\x07";
    reply.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0]);
    reply.extend_from_slice(&((4 + 2 + text.len()) as u16).to_be_bytes());
    reply.extend_from_slice(&[0, 15]);
    reply.extend_from_slice(&((2 + text.len()) as u16).to_be_bytes());
    reply.extend_from_slice(&[0, 10]);
    reply.extend_from_slice(text);
    reply
}

fn refused(query: &[u8], _: u16) -> Vec<u8> {
    dns_reply(query, [0x81, 0x85], 0, 0)
}

/// 127.0.0.1 for A questions, no records for the others.
fn loopback_a(query: &[u8], qtype: u16) -> Vec<u8> {
    if qtype != 1 {
        return dns_reply(query, [0x81, 0x80], 0, 0);
    }
    let mut reply = dns_reply(query, [0x81, 0x80], 1, 0);
    reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1]);
    reply
}

/// `resolvers` are asked in order: a SERVFAIL (with its extended error)
/// moves on to the next server, the answer comes from there and the
/// result names the server that failed and why.
#[test]
fn default_broker_dns_lookup_falls_back_across_resolvers() {
    let failing = udp_dns_server(servfail_rrsigs_missing);
    let working = udp_dns_server(loopback_a);
    let transport = Arc::new(DirectTransport::default());
    let broker = new_plugin_control_network_broker(Some(transport.clone()));
    let lookup = |resolvers: Vec<(IpAddr, i64)>| {
        broker.dns_lookup(PluginControlDNSRequest {
            name: "sub.example.test".into(),
            record_type: "a".into(),
            interface: "test0".into(),
            resolvers,
            timeout: Duration::from_secs(4),
            endpoint_policy: policy(&["127.0.0.1/32"]),
            ..Default::default()
        })
    };
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let response = lookup(vec![(loopback, failing as i64), (loopback, working as i64)]).unwrap_or_else(|err| panic!("DNSLookup() error = {err:#}"));
    assert_eq!(response.records.iter().map(|r| r.sprint()).collect::<Vec<_>>(), ["127.0.0.1"]);
    assert_eq!(response.resolver_failures, [format!("127.0.0.1:{failing}: server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing: no RRSIG)")]);
    let ports: Vec<i64> = transport.dials.lock().unwrap().iter().map(|dial| dial.remote_port).collect();
    assert_eq!(ports, [failing as i64, working as i64], "the servers are asked in the listed order");

    // Every server failed: the error lists each with its reason.
    let refusing = udp_dns_server(refused);
    let err = format!("{:#}", lookup(vec![(loopback, failing as i64), (loopback, refusing as i64)]).unwrap_err());
    assert_eq!(
        err,
        format!("lookup sub.example.test: 127.0.0.1:{failing}: server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing: no RRSIG); 127.0.0.1:{refusing}: server misbehaving (REFUSED)")
    );
    // One server keeps Go's form, now with the RCODE.
    let err = format!("{:#}", lookup(vec![(loopback, refusing as i64)]).unwrap_err());
    assert_eq!(err, format!("lookup sub.example.test on 127.0.0.1:{refusing}: server misbehaving (REFUSED)"));
}

/// An HTTP request through an interface with `resolvers`: the host name
/// resolves past a failing server, and the result says which one failed.
#[test]
fn default_broker_http_falls_back_across_resolvers() {
    let failing = udp_dns_server(servfail_rrsigs_missing);
    let working = udp_dns_server(loopback_a);
    let port = serve_http(|_, _| ok_response("ok", ""), false);
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let transport = Arc::new(DirectTransport::default());
    let broker = new_plugin_control_network_broker(Some(transport.clone()));
    let request = PluginControlHTTPRequest {
        url: format!("http://sub.example.test:{port}/list"),
        interface: "test0".into(),
        resolvers: vec![(loopback, failing as i64), (loopback, working as i64)],
        timeout: Duration::from_secs(5),
        endpoint_policy: policy(&["127.0.0.1/32"]),
        resolver_policy: policy(&["127.0.0.1/32"]),
        ..Default::default()
    };
    let response = broker.http_request(request.clone()).unwrap_or_else(|err| panic!("HTTPRequest() error = {err:#}"));
    assert_eq!(response.body, b"ok");
    let want = format!("127.0.0.1:{failing}: server misbehaving (SERVFAIL, EDE 10 RRSIGs Missing: no RRSIG)");
    assert_eq!(response.resolver_failures, std::slice::from_ref(&want));
    let object = plugin_control_http_response_object_for(&response, "text").unwrap();
    assert_eq!(field(&object, "resolver_failures"), &GoValue::Array(vec![GoValue::String(want)]));
    assert!(transport.dials.lock().unwrap().iter().all(|dial| dial.interface == "test0"));

    // A server list needs its endpoint policy, like resolver_ip.
    let unchecked = PluginControlHTTPRequest { resolver_policy: PluginControlNetEndpointPolicy::default(), ..request };
    assert_eq!(format!("{:#}", broker.http_request(unchecked).unwrap_err()), "HTTP custom resolver endpoint policy is required");
}

#[test]
fn resolvers_parse_and_validate() {
    let ip = |text: &str| text.parse::<IpAddr>().unwrap();
    for (text, want) in [("1.1.1.1", (ip("1.1.1.1"), 53)), (" 8.8.8.8:5353 ", (ip("8.8.8.8"), 5353)), ("2001:db8::1", (ip("2001:db8::1"), 53)), ("[2001:db8::1]:853", (ip("2001:db8::1"), 853))] {
        assert_eq!(parse_plugin_control_resolver(text).unwrap(), want, "{text}");
    }
    for text in ["", "dns.example", "1.1.1.1:0", "1.1.1.1:65536", "[2001:db8::1]", "fe80::1%eth0", "1.1.1.1:53:53"] {
        assert!(parse_plugin_control_resolver(text).is_err(), "{text} parsed");
    }
    let one = vec![(ip("1.1.1.1"), 53)];
    assert!(validate_plugin_control_resolvers(&one, None, "DNS").is_ok());
    assert_eq!(format!("{:#}", validate_plugin_control_resolvers(&one, Some(ip("9.9.9.9")), "DNS").unwrap_err()), "DNS resolvers and resolver_ip cannot be used together");
    let twice = vec![(ip("1.1.1.1"), 53), (ip("1.1.1.1"), 53)];
    assert_eq!(format!("{:#}", validate_plugin_control_resolvers(&twice, None, "HTTP").unwrap_err()), "HTTP resolver 1.1.1.1:53 is listed twice");
    let five: Vec<_> = (1..=5).map(|i| (ip(&format!("192.0.2.{i}")), 53)).collect();
    assert_eq!(format!("{:#}", validate_plugin_control_resolvers(&five, None, "HTTP").unwrap_err()), "HTTP resolvers may list at most 4 servers");
    assert!(validate_plugin_control_resolvers(&[(ip("0.0.0.0"), 53)], None, "DNS").is_err());
}

/// `resolvers` from a plugin: parsed, each server checked against
/// net_access, the merged policy handed to the broker, and the broker's
/// `resolver_failures` returned.
#[test]
fn resolvers_reach_the_broker_inside_net_access() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "client_resolvers",
        r#"{
  "api_version": "v1",
  "id": "client_resolvers",
  "name": "Client Resolvers",
  "version": "1.0.0",
  "kind": "control",
  "actions": [{"id": "request", "runtime_update": "runtime_query"}],
  "control": {
    "main": "control.js",
    "permissions": ["net.dns", "net.http"],
    "net_access": [
      {"interfaces": ["veervpn*"], "operations": ["http"], "remote_cidrs": ["0.0.0.0/0"]},
      {"interfaces": ["veervpn*"], "operations": ["dns"], "remote_cidrs": ["192.0.2.0/24"], "remote_ports": [53]},
      {"interfaces": ["veervpn*"], "operations": ["dns"], "remote_cidrs": ["198.51.100.0/24"], "remote_ports": [5353]},
      {"interfaces": ["eth0"], "operations": ["http"]}
    ]
  }
}"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let rt = new_test_runtime(&db, &cfg);
    let broker = Arc::new(TestBroker {
        http_response: PluginControlHTTPResponse { status_code: 200, status: "200 OK".into(), resolver_failures: vec!["192.0.2.53:53: i/o timeout".into()], ..Default::default() },
        dns_response: PluginControlDNSResponse { name: "sub.example.test".into(), record_type: "a".into(), resolver_failures: vec!["192.0.2.53:53: i/o timeout".into()], ..Default::default() },
        ..Default::default()
    });
    *rt.ext.network_broker.lock() = Some(broker.clone());
    let run = |script: &str| {
        write_plugin_control_script(&dir.0, "client_resolvers", script);
        let plugin = load_test_plugin_by_id(&cfg, "client_resolvers");
        rt.query_action(&plugin, &plugin.actions[0], b"{}").map(|value| veer_gocompat::json::from_slice::<GoValue>(&veer_gocompat::json::marshal(&value).unwrap()).unwrap())
    };

    let value = run(r#"exports.onAction = function () { return net.http.request({interface: "veervpn0", url: "https://sub.example.test/list", resolvers: ["192.0.2.53", "198.51.100.9:5353"]}); };"#)
        .unwrap_or_else(|err| panic!("http: {err:#}"));
    assert_eq!(field(&value, "resolver_failures"), &GoValue::Array(vec![GoValue::String("192.0.2.53:53: i/o timeout".into())]));
    {
        let requests = broker.http_requests.lock().unwrap();
        let req = &requests[0];
        assert_eq!(req.resolvers, vec![("192.0.2.53".parse().unwrap(), 53), ("198.51.100.9".parse().unwrap(), 5353)]);
        assert!(req.resolver_ip.is_none() && req.resolver_policy.authorized, "{req:?}");
        for (server, allowed) in [("192.0.2.53", true), ("198.51.100.9", true), ("203.0.113.1", false)] {
            assert_eq!(req.resolver_policy.allows_ip(Some(server.parse().unwrap())), allowed, "{server}");
        }
    }
    let value = run(r#"exports.onAction = function () { return net.dns.lookup({interface: "veervpn0", name: "sub.example.test", type: "a", resolvers: ["192.0.2.53"]}); };"#)
        .unwrap_or_else(|err| panic!("dns: {err:#}"));
    assert!(has(&value, "resolver_failures"), "{value:?}");
    assert_eq!(broker.dns_requests.lock().unwrap()[0].resolvers, vec![("192.0.2.53".parse().unwrap(), 53)]);

    let before = broker.http_requests.lock().unwrap().len();
    for (resolvers, want) in [
        (r#"["203.0.113.1"]"#, "is outside remote_cidrs"),
        // 5353 is declared only for 198.51.100.0/24.
        (r#"["192.0.2.53:5353"]"#, "for 192.0.2.53:5353 is outside remote_cidrs"),
        (r#"["dns.example"]"#, "must be an IP address with an optional port"),
        (r#""192.0.2.53""#, "resolvers must be an array of DNS server addresses"),
        (r#"[]"#, "resolvers must list 1 to 4 DNS servers"),
        (r#"["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"]"#, "resolvers must list 1 to 4 DNS servers"),
        (r#"["192.0.2.53", "192.0.2.53"]"#, "resolver 192.0.2.53:53 is listed twice"),
    ] {
        let script = format!(r#"exports.onAction = function () {{ return net.http.request({{interface: "veervpn0", url: "https://sub.example.test/", resolvers: {resolvers}}}); }};"#);
        let err = run(&script).unwrap_err();
        assert!(format!("{err:#}").contains(want), "{resolvers}: {err:#}, want {want}");
    }
    let err = run(r#"exports.onAction = function () { return net.http.request({interface: "veervpn0", url: "https://sub.example.test/", resolver_ip: "192.0.2.53", resolvers: ["192.0.2.54"]}); };"#).unwrap_err();
    assert!(format!("{err:#}").contains("resolvers and resolver_ip cannot be used together"), "{err:#}");
    // No dns access on the interface: a server list is refused like resolver_ip.
    let err = run(r#"exports.onAction = function () { return net.http.request({interface: "eth0", url: "https://sub.example.test/", resolvers: ["192.0.2.53"]}); };"#).unwrap_err();
    assert!(format!("{err:#}").contains("net_access operation dns on interface eth0 is not declared"), "{err:#}");
    assert_eq!(broker.http_requests.lock().unwrap().len(), before, "a refused call reached the broker");
    rt.close_runtime().unwrap();
}

/// What a client asked the test proxy for, in its own words.
type ProxyLog = Arc<Mutex<Vec<String>>>;

fn pipe(client: TcpStream, port: u16) {
    let target = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let (mut from_client, mut to_target) = (client.try_clone().unwrap(), target.try_clone().unwrap());
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_target);
        let _ = to_target.shutdown(std::net::Shutdown::Write);
    });
    let (mut from_target, mut to_client) = (target, client);
    let _ = std::io::copy(&mut from_target, &mut to_client);
    let _ = to_client.shutdown(std::net::Shutdown::Write);
}

/// An HTTP proxy for which every target is the loopback: CONNECT opens a
/// tunnel, anything else is answered by the proxy itself. `user:password`
/// when `login` is given.
fn http_proxy(login: Option<&'static str>, log: ProxyLog) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let log = log.clone();
            std::thread::spawn(move || {
                let mut client = client;
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && client.read(&mut byte).unwrap_or(0) == 1 {
                    head.push(byte[0]);
                }
                let head = String::from_utf8(head).unwrap();
                let line = head.lines().next().unwrap_or("").to_string();
                log.lock().unwrap().push(head.clone());
                let wanted = login.map(|login| format!("Proxy-Authorization: Basic {}\r\n", veer_gocompat::base64::encode_to_string(login.as_bytes())));
                if wanted.is_some_and(|wanted| !head.contains(&wanted)) {
                    let _ = client.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                    return;
                }
                let Some(target) = line.strip_prefix("CONNECT ").and_then(|rest| rest.split(' ').next()) else {
                    let _ = client.write_all(ok_response("by the proxy", "").as_bytes());
                    return;
                };
                let port: u16 = target.rsplit(':').next().unwrap().parse().unwrap();
                if port == 1 {
                    let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
                    return;
                }
                client.write_all(b"HTTP/1.1 200 Connection established\r\nProxy-Agent: test\r\n\r\n").unwrap();
                pipe(client, port);
            });
        }
    });
    port
}

/// A SOCKS5 proxy for which every target is the loopback.
fn socks5_proxy(login: Option<(&'static str, &'static str)>, log: ProxyLog) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let log = log.clone();
            std::thread::spawn(move || {
                let mut client = client;
                let read = |client: &mut TcpStream, count: usize| {
                    let mut bytes = vec![0u8; count];
                    client.read_exact(&mut bytes).unwrap();
                    bytes
                };
                let methods = read(&mut client, 2)[1] as usize;
                let methods = read(&mut client, methods);
                let method = if login.is_some() { 2 } else { 0 };
                if !methods.contains(&method) {
                    client.write_all(&[5, 0xff]).unwrap();
                    return;
                }
                client.write_all(&[5, method]).unwrap();
                if let Some((user, password)) = login {
                    let length = read(&mut client, 2)[1] as usize;
                    let got_user = read(&mut client, length);
                    let length = read(&mut client, 1)[0] as usize;
                    let got_password = read(&mut client, length);
                    let right = got_user == user.as_bytes() && got_password == password.as_bytes();
                    client.write_all(&[1, !right as u8]).unwrap();
                    if !right {
                        return;
                    }
                }
                let request = read(&mut client, 4);
                assert_eq!(request[..3], [5, 1, 0]);
                let host = match request[3] {
                    1 => read(&mut client, 4).iter().map(u8::to_string).collect::<Vec<_>>().join("."),
                    3 => {
                        let length = read(&mut client, 1)[0] as usize;
                        String::from_utf8(read(&mut client, length)).unwrap()
                    }
                    other => panic!("address type {other}"),
                };
                let port = u16::from_be_bytes(read(&mut client, 2).try_into().unwrap());
                log.lock().unwrap().push(format!("{host}:{port}"));
                if port == 1 {
                    client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
                    return;
                }
                // The bound address as a name: the longest form to skip.
                client.write_all(&[5, 0, 0, 3, 4, b'b', b'a', b'c', b'k', 0, 80]).unwrap();
                pipe(client, port);
            });
        }
    });
    port
}

fn proxy(url: &str, username: &str, password: &str) -> Option<proxy::PluginControlHTTPProxy> {
    Some(proxy::PluginControlHTTPProxy::parse(url, username, password).unwrap_or_else(|err| panic!("{url}: {err:#}")))
}

/// Through a proxy the host opens one connection, to the proxy; the target's
/// name goes to the proxy unresolved, and TLS is end to end.
#[test]
fn default_broker_http_through_proxies() {
    let plain = serve_http(|path, _| ok_response(&format!("plain {path}"), ""), false);
    let tls = serve_http(|path, _| ok_response(&format!("tls {path}"), ""), true);
    let transport = Arc::new(DirectTransport::default());
    let broker = new_plugin_control_network_broker(Some(transport.clone()));
    let base = PluginControlHTTPRequest {
        interface: "test0".into(),
        timeout: Duration::from_secs(5),
        server_name: "127.0.0.1".into(),
        ca_pem: TEST_CA.as_bytes().to_vec(),
        // What a plugin without remote_cidrs has: the name is not checked.
        endpoint_policy: PluginControlNetEndpointPolicy { authorized: true, any_ip: true, ..Default::default() },
        proxy_policy: policy(&["127.0.0.1/32"]),
        ..Default::default()
    };
    let get = |url: &str, proxy: Option<proxy::PluginControlHTTPProxy>| broker.http_request(PluginControlHTTPRequest { url: url.into(), proxy, ..base.clone() });
    let text = |result: Result<PluginControlHTTPResponse>| String::from_utf8(result.unwrap_or_else(|err| panic!("{err:#}")).body).unwrap();
    let error = |result: Result<PluginControlHTTPResponse>| format!("{:#}", result.unwrap_err());

    let log = ProxyLog::default();
    let port = http_proxy(Some("me:p:ss"), log.clone());
    let url = format!("http://127.0.0.1:{port}");
    let login = proxy(&url, "me", "p:ss");
    assert_eq!(text(get("http://lists.example.test:8080/a%20b?x=1", login.clone())), "by the proxy");
    let head = log.lock().unwrap().pop().unwrap();
    assert!(head.starts_with("GET http://lists.example.test:8080/a%20b?x=1 HTTP/1.1\r\n"), "{head}");
    assert!(head.contains("\r\nHost: lists.example.test:8080\r\n"), "{head}");
    assert_eq!(text(get(&format!("https://lists.example.test:{tls}/list"), login.clone())), "tls /list");
    let head = log.lock().unwrap().pop().unwrap();
    assert!(head.starts_with(&format!("CONNECT lists.example.test:{tls} HTTP/1.1\r\nHost: lists.example.test:{tls}\r\nProxy-Authorization: Basic ")), "{head}");
    assert!(error(get("https://lists.example.test:1/", login.clone())).ends_with(&format!("proxy 127.0.0.1:{port}: CONNECT to lists.example.test:1 was refused: HTTP 502 Bad Gateway")));
    assert!(error(get("https://lists.example.test/", proxy(&url, "", ""))).ends_with("a user name and password are required (HTTP 407)"));
    let refused = error(get("https://lists.example.test/", proxy(&url, "me", "wrong-secret")));
    assert!(refused.ends_with("the user name or password was refused (HTTP 407)") && !refused.contains("wrong-secret"), "{refused}");
    assert_eq!(get("http://lists.example.test/", proxy(&url, "", "")).unwrap().status_code, 407, "a forwarded request gets the proxy's own answer");

    let log = ProxyLog::default();
    let port = socks5_proxy(Some(("me", "secret")), log.clone());
    let url = format!("socks5://127.0.0.1:{port}");
    let login = proxy(&url, "me", "secret");
    assert_eq!(text(get(&format!("http://lists.example.test:{plain}/x"), login.clone())), "plain /x");
    assert_eq!(text(get(&format!("https://127.0.0.1:{tls}/y"), login.clone())), "tls /y");
    assert_eq!(*log.lock().unwrap(), [format!("lists.example.test:{plain}"), format!("127.0.0.1:{tls}")]);
    assert!(error(get("http://lists.example.test:1/", login)).ends_with("the connection to lists.example.test:1 failed: connection refused (SOCKS5 5)"));
    assert!(error(get("http://lists.example.test/", proxy(&url, "me", "wrong"))).ends_with("the user name or password was refused"));
    assert!(error(get("http://lists.example.test/", proxy(&url, "", ""))).ends_with("a user name and password are required"));
    let open = socks5_proxy(None, ProxyLog::default());
    assert_eq!(text(get(&format!("http://lists.example.test:{plain}/z"), proxy(&format!("socks5h://127.0.0.1:{open}"), "unused", "x"))), "plain /z");

    // Something that is no proxy, and one that says nothing.
    let web = serve_http(|_, _| "SSH-2.0-test\r\n\r\n".to_string(), false);
    assert!(error(get("https://lists.example.test/", proxy(&format!("http://127.0.0.1:{web}"), "", ""))).ends_with("the answer to CONNECT is not HTTP"));
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let waiting = PluginControlHTTPRequest {
        url: "https://lists.example.test/".into(),
        proxy: proxy(&format!("http://127.0.0.1:{}", silent.local_addr().unwrap().port()), "", ""),
        timeout: Duration::from_millis(200),
        ..base.clone()
    };
    assert!(error(broker.http_request(waiting)).contains("Client.Timeout exceeded"));

    let dials = transport.dials.lock().unwrap().clone();
    assert!(dials.iter().all(|dial| dial.interface == "test0" && dial.remote_ip == Some("127.0.0.1".parse().unwrap())), "{dials:?}");
    assert!(!dials.iter().any(|dial| [plain as i64, tls as i64].contains(&dial.remote_port)), "a target was dialed directly: {dials:?}");

    // The proxy's own address is held against its policy.
    let outside = PluginControlHTTPRequest { url: "http://lists.example.test/".into(), proxy: proxy(&url, "", ""), proxy_policy: policy(&["192.0.2.0/24"]), ..base.clone() };
    assert!(error(broker.http_request(outside)).contains("127.0.0.1: proxy is outside declared remote_cidrs"));
    let unchecked = PluginControlHTTPRequest { url: "http://lists.example.test/".into(), proxy: proxy(&url, "", ""), proxy_policy: Default::default(), ..base.clone() };
    assert_eq!(error(broker.http_request(unchecked)), "HTTP proxy endpoint policy is required");
}

#[test]
fn proxies_parse_and_validate() {
    let parse = |url: &str, username: &str, password: &str| proxy::PluginControlHTTPProxy::parse(url, username, password);
    for (url, address) in [
        ("http://proxy.lan:3128", "proxy.lan:3128"),
        ("HTTP://Proxy.LAN:3128/", "proxy.lan:3128"),
        ("socks5://192.0.2.1:1080", "192.0.2.1:1080"),
        ("socks5h://[2001:db8::1]:1080", "[2001:db8::1]:1080"),
    ] {
        assert_eq!(parse(url, "", "").unwrap_or_else(|err| panic!("{url}: {err:#}")).address(), address);
    }
    let form = "HTTP proxy must be http://host:port or socks5://host:port";
    for (url, username, password, want) in [
        ("", "", "", form),
        ("proxy.lan:3128", "", "", form),
        ("http://proxy.lan", "", "", form),
        ("http://proxy.lan:0", "", "", form),
        ("http://proxy.lan:3128/path", "", "", form),
        ("http://proxy.lan:3128?x=1", "", "", form),
        ("socks4://proxy.lan:1080", "", "", form),
        ("http://0.0.0.0:3128", "", "", form),
        ("http://pro_xy!.lan:3128", "", "", form),
        ("https://proxy.lan:3128", "", "", "HTTP proxy over TLS (https://) is not supported"),
        ("http://me:secret@proxy.lan:3128", "", "", "HTTP proxy credentials go in proxy_username and proxy_password, not in the address"),
        ("http://proxy.lan:3128", "", "secret", "HTTP proxy_password needs a proxy_username"),
        ("http://proxy.lan:3128", "a:b", "", "HTTP proxy_username must not contain a colon"),
        ("http://proxy.lan:3128", "a\r\nX: 1", "", "HTTP proxy credentials must be at most 255 bytes without control characters"),
    ] {
        assert_eq!(format!("{:#}", parse(url, username, password).map(|_| ()).unwrap_err()), want, "{url} {username:?}");
    }
    let shown = format!("{:?}", parse("http://proxy.lan:3128", "me", "secret").unwrap());
    assert!(shown.contains("proxy.lan:3128") && !shown.contains("secret"), "{shown}");
}

/// `proxy` from a plugin: the target and the proxy are both held against
/// net_access before the broker sees the request.
#[test]
fn proxies_reach_the_broker_inside_net_access() {
    let dir = TempDir::new();
    write_test_plugin(
        &dir.0,
        "client_proxy",
        r#"{
  "api_version": "v1",
  "id": "client_proxy",
  "name": "Client Proxy",
  "version": "1.0.0",
  "kind": "control",
  "actions": [{"id": "request", "runtime_update": "runtime_query"}],
  "control": {
    "main": "control.js",
    "permissions": ["net.http"],
    "net_access": [
      {"interfaces": ["eth0"], "operations": ["http"], "remote_hosts": ["lists.example.test"]},
      {"interfaces": ["eth0"], "operations": ["http"], "remote_cidrs": ["192.0.2.0/24"], "remote_ports": [3128]},
      {"interfaces": ["eth1"], "operations": ["http"], "remote_cidrs": ["0.0.0.0/0"]},
      {"interfaces": ["eth2"], "operations": ["http"], "remote_cidrs": ["0.0.0.0/0", "::/0"]}
    ]
  }
}"#,
    );
    let db = open_test_db();
    let cfg = Arc::new(plugins_enabled_test_config(Config { plugins_dir: dir.0.to_string_lossy().into_owned(), ..Default::default() }));
    let rt = new_test_runtime(&db, &cfg);
    let broker = Arc::new(TestBroker { http_response: PluginControlHTTPResponse { status_code: 200, ..Default::default() }, ..Default::default() });
    *rt.ext.network_broker.lock() = Some(broker.clone());
    let run = |request: &str| {
        write_plugin_control_script(&dir.0, "client_proxy", &format!("exports.onAction = function () {{ return net.http.request({request}); }};"));
        let plugin = load_test_plugin_by_id(&cfg, "client_proxy");
        rt.query_action(&plugin, &plugin.actions[0], b"{}").map(|_| ()).map_err(|err| format!("{err:#}"))
    };

    run(r#"{interface: "eth0", url: "https://lists.example.test/a", proxy: "http://192.0.2.1:3128", proxy_username: "me", proxy_password: "secret"}"#).unwrap();
    {
        let requests = broker.http_requests.lock().unwrap();
        let proxy = requests[0].proxy.as_ref().unwrap();
        assert_eq!((proxy.address().as_str(), proxy.username.as_str(), proxy.password.as_str()), ("192.0.2.1:3128", "me", "secret"));
        let policy = &requests[0].proxy_policy;
        assert!(policy.allows_ip(Some("192.0.2.1".parse().unwrap())) && !policy.allows_ip(Some("198.51.100.1".parse().unwrap())));
        assert!(!format!("{:?}", requests[0]).contains("secret"), "the password is in the request's debug form");
    }
    for (request, want) in [
        (r#"{interface: "eth0", url: "https://lists.example.test/", proxy: "http://198.51.100.1:3128"}"#, "for 198.51.100.1:3128 is outside remote_cidrs"),
        (r#"{interface: "eth0", url: "https://lists.example.test/", proxy: "http://192.0.2.1:8080"}"#, "for 192.0.2.1:8080 is not declared"),
        (r#"{interface: "eth0", url: "https://other.example.test/", proxy: "http://192.0.2.1:3128"}"#, "for other.example.test:443 is not declared"),
        // A name limited by addresses: through a proxy they are never seen.
        (r#"{interface: "eth1", url: "https://lists.example.test/", proxy: "http://192.0.2.1:3128"}"#, "lists.example.test is resolved by the proxy and cannot be checked against remote_cidrs"),
        (r#"{interface: "eth0", url: "https://lists.example.test/", proxy: "https://192.0.2.1:3128"}"#, "over TLS (https://) is not supported"),
        (r#"{interface: "eth0", url: "https://lists.example.test/", proxy_username: "me"}"#, "proxy_username and proxy_password need a proxy"),
    ] {
        let err = run(request).unwrap_err();
        assert!(err.contains(want), "{request}: {err}");
    }
    assert_eq!(broker.http_requests.lock().unwrap().len(), 1, "a refused call reached the broker");
    run(r#"{interface: "eth1", url: "https://203.0.113.7/", proxy: "socks5://192.0.2.1:1080"}"#).unwrap();
    // All of IPv4 and IPv6 is no limit: whatever the name is, it is inside.
    run(r#"{interface: "eth2", url: "https://lists.example.test/", proxy: "http://proxy.example.test:3128", reuse_connection: true}"#).unwrap();
    {
        let requests = broker.http_requests.lock().unwrap();
        let last = requests.last().unwrap();
        assert_eq!((last.plugin.as_str(), last.reuse_connection), ("client_proxy", true));
        assert!(!requests[0].reuse_connection, "connections are kept on request only");
    }
    rt.close_runtime().unwrap();
}

/// An HTTP/1.1 server that keeps its connections: every request is logged
/// as `<connection> <head>`. `/close` says that it closes, `/drop` closes
/// without a word after its answer, and `/once` hangs up on every request
/// of a connection but the first.
fn keep_alive_server(tls: bool, log: ProxyLog) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = tls.then(test_server_config);
    std::thread::spawn(move || {
        for (number, stream) in listener.incoming().flatten().enumerate() {
            let (log, config) = (log.clone(), config.clone());
            std::thread::spawn(move || {
                let serve = |io: &mut dyn ReadWrite| {
                    for served in 0.. {
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n") {
                            if io.read(&mut byte).unwrap_or(0) == 0 {
                                return;
                            }
                            head.push(byte[0]);
                        }
                        let head = String::from_utf8(head).unwrap();
                        let path = head.split_whitespace().nth(1).unwrap().to_string();
                        log.lock().unwrap().push(format!("{number} {head}"));
                        if path == "/once" && served > 0 {
                            return;
                        }
                        let body = if head.starts_with("HEAD") { "" } else { path.as_str() };
                        let extra = if path == "/close" { "Connection: close\r\n" } else { "" };
                        let answer = match path.as_str() {
                            "/moved" => "HTTP/1.1 302 Found\r\nLocation: /target\r\nContent-Length: 0\r\n\r\n".to_string(),
                            _ => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n{extra}\r\n{body}", path.len()),
                        };
                        if io.write_all(answer.as_bytes()).and_then(|_| io.flush()).is_err() || matches!(path.as_str(), "/close" | "/drop") {
                            return;
                        }
                    }
                };
                match config {
                    Some(config) => serve(&mut rustls::StreamOwned::new(rustls::ServerConnection::new(config).unwrap(), stream)),
                    None => {
                        let mut stream = stream;
                        serve(&mut stream)
                    }
                }
            });
        }
    });
    port
}

fn kept_request(url: String) -> PluginControlHTTPRequest {
    PluginControlHTTPRequest {
        url,
        interface: "test0".into(),
        timeout: Duration::from_secs(5),
        follow_redirects: true,
        ca_pem: TEST_CA.as_bytes().to_vec(),
        endpoint_policy: policy(&["127.0.0.1/32"]),
        reuse_connection: true,
        plugin: "dns_core".into(),
        ..Default::default()
    }
}

/// Parts of one file come over one connection, TLS included; a request
/// that does not ask for it opens and closes its own.
#[test]
fn a_kept_connection_serves_the_next_request() {
    for tls in [false, true] {
        let log = ProxyLog::default();
        let port = keep_alive_server(tls, log.clone());
        let transport = Arc::new(DirectTransport::default());
        let broker = new_plugin_control_network_broker(Some(transport.clone()));
        let scheme = if tls { "https" } else { "http" };
        let get = |path: &str, edit: &dyn Fn(&mut PluginControlHTTPRequest)| {
            let mut request = kept_request(format!("{scheme}://127.0.0.1:{port}{path}"));
            edit(&mut request);
            let response = broker.http_request(request).unwrap_or_else(|err| panic!("{path}: {err:#}"));
            (String::from_utf8(response.body).unwrap(), response.connection_reused)
        };
        let as_is = |_: &mut PluginControlHTTPRequest| {};
        assert_eq!(get("/1", &as_is), ("/1".into(), Some(false)));
        assert_eq!(get("/2", &as_is), ("/2".into(), Some(true)));
        assert_eq!(get("/3", &|request| request.method = "HEAD".into()), (String::new(), Some(true)));
        // A redirect and its target, on the same connection as well.
        assert_eq!(get("/moved", &as_is), ("/target".into(), Some(true)));
        assert_eq!(transport.dials.lock().unwrap().len(), 1);
        assert!(log.lock().unwrap().iter().all(|entry| entry.starts_with("0 ") && !entry.contains("Connection:")), "{:?}", log.lock().unwrap());

        // Not asked for, or not a request that may be sent twice.
        assert_eq!(get("/4", &|request| request.reuse_connection = false), ("/4".into(), None));
        assert!(log.lock().unwrap().last().unwrap().contains("\r\nConnection: close\r\n"));
        assert_eq!(get("/5", &|request| request.method = "POST".into()), ("/5".into(), Some(false)));
        assert!(log.lock().unwrap().last().unwrap().contains("\r\nConnection: close\r\n"));
        assert_eq!(transport.dials.lock().unwrap().len(), 3);
        assert_eq!(get("/6", &as_is), ("/6".into(), Some(true)));

        // Whatever decides where the request goes or who is trusted.
        let others: [&dyn Fn(&mut PluginControlHTTPRequest); 7] = [
            &|request| request.plugin = "vpn_core".into(),
            &|request| request.interface = "test1".into(),
            &|request| request.source_ip = Some("127.0.0.1".parse().unwrap()),
            &|request| request.namespace = "lab".into(),
            &|request| request.resolvers = vec![("127.0.0.1".parse().unwrap(), 53)],
            &|request| request.server_name = "127.0.0.1".into(),
            &|request| request.ca_pem.push(b'\n'),
        ];
        for (number, other) in others.iter().enumerate() {
            let edit = |request: &mut PluginControlHTTPRequest| {
                request.resolver_policy = policy(&["127.0.0.1/32"]);
                other(request)
            };
            assert_eq!(get("/7", &edit).1, Some(false), "change {number}");
        }
        assert_eq!(get("/8", &|request| request.plugin = String::new()).1, Some(false), "nobody to keep it for");
        // What the plugin may reach now counts, not what it could then.
        let refused = PluginControlHTTPRequest { endpoint_policy: policy(&["192.0.2.0/24"]), ..kept_request(format!("{scheme}://127.0.0.1:{port}/9")) };
        assert!(format!("{:#}", broker.http_request(refused).unwrap_err()).contains("outside declared remote_cidrs"));
    }
}

#[test]
fn a_kept_connection_goes_to_the_same_proxy_login() {
    let (log, proxied) = (ProxyLog::default(), ProxyLog::default());
    let port = keep_alive_server(true, log.clone());
    let http = http_proxy(Some("me:secret"), proxied.clone());
    let socks = socks5_proxy(Some(("me", "secret")), proxied.clone());
    let broker = new_plugin_control_network_broker(Some(Arc::new(DirectTransport::default())));
    for url in [format!("http://127.0.0.1:{http}"), format!("socks5://127.0.0.1:{socks}")] {
        let get = |password: &str| {
            broker.http_request(PluginControlHTTPRequest { proxy: proxy(&url, "me", password), proxy_policy: policy(&["127.0.0.1/32"]), ..kept_request(format!("https://127.0.0.1:{port}/part")) })
        };
        assert_eq!(get("secret").unwrap().connection_reused, Some(false));
        assert_eq!(get("secret").unwrap().connection_reused, Some(true));
        assert!(format!("{:#}", get("wrong").unwrap_err()).contains("was refused"), "a connection opened with another password was used");
    }
}

/// A server may close at any moment: told, untold, or just as the next
/// request arrives. None of that is an error of the request.
#[test]
fn a_closed_kept_connection_is_replaced() {
    for tls in [false, true] {
        let log = ProxyLog::default();
        let port = keep_alive_server(tls, log.clone());
        let transport = Arc::new(DirectTransport::default());
        let broker = DefaultPluginControlNetworkBroker { transport: Some(transport.clone()), pool: pool::HttpPool::new() };
        let scheme = if tls { "https" } else { "http" };
        let get = |path: &str| broker.http_request(kept_request(format!("{scheme}://127.0.0.1:{port}{path}"))).unwrap_or_else(|err| panic!("{path}: {err:#}"));
        assert_eq!(get("/close").connection_reused, Some(false));
        assert_eq!(broker.pool.idle_connections(), 0, "the server said that it closes");
        assert_eq!(get("/drop").connection_reused, Some(false));
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(get("/once").connection_reused, Some(false));
        let dials = transport.dials.lock().unwrap().len();
        let response = get("/once");
        assert_eq!((response.connection_reused, response.body.as_slice()), (Some(false), b"/once".as_slice()));
        assert_eq!(transport.dials.lock().unwrap().len(), dials + 1);
        // The rest of a body that is too large is not read.
        let long = PluginControlHTTPRequest { max_response_bytes: 4, ..kept_request(format!("{scheme}://127.0.0.1:{port}/longer")) };
        broker.pool.close_plugin("dns_core");
        assert!(format!("{:#}", broker.http_request(long).unwrap_err()).contains("exceeds 4 bytes"));
        assert_eq!(broker.pool.idle_connections(), 0);
    }
}

#[test]
fn kept_connections_are_few_and_short_lived() {
    let log = ProxyLog::default();
    let ports: Vec<u16> = (0..12).map(|_| keep_alive_server(false, log.clone())).collect();
    let broker = DefaultPluginControlNetworkBroker { transport: Some(Arc::new(DirectTransport::default())), pool: pool::HttpPool::with_idle(Duration::from_millis(400)) };
    let get = |port: u16, plugin: &str| {
        broker.http_request(PluginControlHTTPRequest { plugin: plugin.into(), ..kept_request(format!("http://127.0.0.1:{port}/x")) }).unwrap_or_else(|err| panic!("{err:#}")).connection_reused
    };
    for port in &ports {
        assert_eq!(get(*port, "dns_core"), Some(false));
    }
    assert!(broker.pool.idle_connections() <= 8, "{} kept", broker.pool.idle_connections());
    assert_eq!(get(ports[11], "dns_core"), Some(true), "the newest is kept");
    assert_eq!(get(ports[0], "vpn_core"), Some(false));
    broker.close_plugin("dns_core");
    assert_eq!(broker.pool.idle_connections(), 1, "a plugin that went takes only its own connections along");
    let deadline = Instant::now() + Duration::from_secs(5);
    while broker.pool.idle_connections() > 0 {
        assert!(Instant::now() < deadline, "an idle connection was never closed");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The thread that closes them starts again with the next one.
    assert_eq!(get(ports[0], "vpn_core"), Some(false));
    assert_eq!(get(ports[0], "vpn_core"), Some(true));
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(broker.pool.idle_connections(), 0);
}

/// `process.binaryInstall` downloads: through the proxy only, TLS checked
/// against the source, and an error says what the proxy said.
#[test]
fn core_downloads_go_through_proxies() {
    use crate::plugin_process_binaries::{HttpsPluginBinaryFetcher, PluginBinaryFetcher, PluginBinaryRoute};
    use rustls::pki_types::pem::PemObject;
    let source = serve_http(|path, _| ok_response(&format!("core {path}"), ""), true);
    let fetcher = HttpsPluginBinaryFetcher {
        extra_roots: rustls::pki_types::CertificateDer::pem_slice_iter(TEST_CA.as_bytes()).map(|cert| cert.unwrap()).collect(),
        // Were the source dialed, it would be here: nothing listens.
        connect_to: Some("127.0.0.1:9".parse().unwrap()),
    };
    let get = |url: &str, proxy: Option<proxy::PluginControlHTTPProxy>| -> Result<String> {
        let route = PluginBinaryRoute { proxy, ..Default::default() };
        let mut download = fetcher.get_via(url, &route, Default::default(), Instant::now() + Duration::from_secs(5))?;
        let mut body = String::new();
        download.body.read_to_string(&mut body)?;
        Ok(body)
    };
    let log = ProxyLog::default();
    let http = format!("http://127.0.0.1:{}", http_proxy(Some("me:secret"), log.clone()));
    let socks = format!("socks5://127.0.0.1:{}", socks5_proxy(Some(("me", "secret")), log.clone()));
    let url = format!("https://127.0.0.1:{source}/mihomo.gz");
    assert_eq!(get(&url, proxy(&http, "me", "secret")).unwrap(), "core /mihomo.gz");
    assert_eq!(get(&url, proxy(&socks, "me", "secret")).unwrap(), "core /mihomo.gz");
    assert_eq!(log.lock().unwrap().len(), 2);
    let refused = format!("{:#}", get(&url, proxy(&http, "me", "wrong")).unwrap_err());
    assert!(refused.contains("the user name or password was refused") && !refused.contains("wrong"), "{refused}");
    let closed = format!("{:#}", get(&url, proxy("http://127.0.0.1:9", "", "")).unwrap_err());
    assert!(closed.starts_with("binary source request failed: proxy 127.0.0.1:9: "), "{closed}");
}
