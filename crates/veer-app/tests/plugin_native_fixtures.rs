//! The native plugin protocol and the plugin network client against the Go
//! daemon: tests/fixtures/plugin_native/cases.json holds frames to encode
//! and byte streams to decode, message kinds, plugins for the required host
//! features, LOAD configs, URLs, HTTP and DNS requests to validate and
//! response shapes; results.jsonl is what Go made of each (see
//! tests/gocompat/plugin_native_fixture_test.go.txt). Every line must match
//! byte for byte.

use std::collections::BTreeMap;
use std::time::Duration;

use veer_app::model::{
    LoadedPlugin, PluginCompatibility, PluginControl, PluginEventSubscription, PluginHook, PluginNetAccess, PluginObject, PluginObjectStateMap,
    PluginObjectVariant, PluginService,
};
use veer_app::plugin_control_client::url::parse_go_url;
use veer_app::plugin_control_client::{
    canonical_header_key, plugin_control_http_origin, plugin_control_http_remote_port, plugin_control_http_response_object, sorted_plugin_control_dns_records,
    validate_plugin_control_dns_request, validate_plugin_control_dns_response, validate_plugin_control_http_request, PluginControlDNSRequest,
    PluginControlDNSResponse, PluginControlHTTPRequest, PluginControlHTTPResponse,
};
use veer_app::plugin_host_preflight::plugin_required_host_features;
use veer_app::plugin_host_runtime::bounded_plugin_host_error;
use veer_app::plugin_native_instance::plugin_native_load_config;
use veer_app::plugin_native_protocol::pipe::plugin_native_pipe;
use veer_app::plugin_native_protocol::{
    encode_plugin_native_frame, plugin_native_message_kind, PluginNativeConn, PluginNativeFrame, PluginNativeFrameReader,
};
use veer_app::plugin_native_worker::PluginNativeInstanceHooks;
use veer_gocompat::go_json_struct;
use veer_gocompat::json::{self, GoMap, GoSlice, GoValue};

const CASES: &str = include_str!("fixtures/plugin_native/cases.json");
const RESULTS: &str = include_str!("fixtures/plugin_native/results.jsonl");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn field<'a>(value: &'a GoValue, name: &str) -> Option<&'a GoValue> {
    value.get(name).filter(|value| !matches!(value, GoValue::Nil))
}

fn string(value: &GoValue, name: &str) -> String {
    field(value, name).map(|value| value.sprint()).unwrap_or_default()
}

fn int(value: &GoValue, name: &str) -> i64 {
    match field(value, name) {
        Some(GoValue::Float(f)) => *f as i64,
        Some(GoValue::Int(i)) => *i,
        _ => 0,
    }
}

fn strings(value: &GoValue, name: &str) -> Option<Vec<String>> {
    match field(value, name) {
        Some(GoValue::Array(items)) => Some(items.iter().map(GoValue::sprint).collect()),
        _ => None,
    }
}

fn slice(values: Option<Vec<String>>) -> GoSlice<String> {
    match values {
        Some(values) => values.into(),
        None => GoSlice::nil(),
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct DecodedFrame ["app.riirNativeDecodedFrame"] {
        frame_type: u8 => "type" as "uint8",
        flags: u8 => "flags" as "uint8",
        instance: u32 => "instance" as "uint32",
        id: String => "id",
        reference: String => "ref",
        status: i32 => "status" as "int32",
        name: String => "name",
        payload: String => "payload",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct UrlResult ["app.riirNativeURL"] {
        scheme: String => "scheme",
        opaque: String => "opaque",
        user: bool => "user",
        host: String => "host",
        hostname: String => "hostname",
        port: String => "port",
        path: String => "path",
        raw_query: String => "raw_query",
        fragment: String => "fragment",
        string: String => "string",
        request_uri: String => "request_uri",
    }
}

go_json_struct! {
    #[derive(Debug, Default)]
    struct CaseResult ["app.riirNativeResult"] {
        op: String => "op",
        hex: String => "hex" [omitempty],
        frames: GoSlice<DecodedFrame> => "frames" [omitempty],
        kind: u32 => "kind" [omitempty] as "uint32",
        features: GoSlice<String> => "features" [omitempty],
        json: String => "json" [omitempty],
        url: Option<Box<UrlResult>> => "url" [omitempty],
        http: GoMap<String, GoValue> => "http" [omitempty],
        dns: GoMap<String, GoValue> => "dns" [omitempty],
        text: String => "text" [omitempty],
        error: String => "error" [omitempty],
    }
}

fn object(entries: Vec<(&str, GoValue)>) -> GoMap<String, GoValue> {
    entries.into_iter().map(|(key, value)| (key.to_string(), value)).collect::<BTreeMap<_, _>>().into()
}

fn run_case(case: &GoValue) -> CaseResult {
    let op = string(case, "op");
    let mut result = CaseResult { op: op.clone(), ..Default::default() };
    match op.as_str() {
        "encode" => {
            let f = field(case, "frame").unwrap();
            result.hex = hex(&encode_plugin_native_frame(&PluginNativeFrame {
                frame_type: int(f, "type") as u8,
                flags: int(f, "flags") as u8,
                instance: int(f, "instance") as u32,
                id: string(f, "id").parse().unwrap(),
                reference: string(f, "ref").parse().unwrap(),
                status: int(f, "status") as i32,
                name: unhex(&string(f, "name")),
                payload: unhex(&string(f, "payload")),
            }));
        }
        "decode" => {
            let (host, writer) = plugin_native_pipe();
            writer.write_all(&unhex(&string(case, "input"))).unwrap();
            writer.close();
            let mut reader = PluginNativeFrameReader::new(host, int(case, "max") as usize);
            let mut frames = Vec::new();
            loop {
                match reader.read() {
                    Ok(frame) => frames.push(DecodedFrame {
                        frame_type: frame.frame_type,
                        flags: frame.flags,
                        instance: frame.instance,
                        id: frame.id.to_string(),
                        reference: frame.reference.to_string(),
                        status: frame.status,
                        name: hex(&frame.name),
                        payload: hex(&frame.payload),
                    }),
                    Err(err) => {
                        result.error = err.to_string();
                        break;
                    }
                }
            }
            result.frames = if frames.is_empty() { GoSlice::nil() } else { frames.into() };
        }
        "kind" => result.kind = plugin_native_message_kind(&string(case, "kind")),
        "required_features" => {
            let p = field(case, "plugin").unwrap();
            let mut plugin = LoadedPlugin::default();
            plugin.plugin_manifest_id = "case".into();
            if let Some(features) = strings(p, "compat_features").filter(|features| !features.is_empty()) {
                plugin.plugin_manifest__compatibility = Some(Box::new(PluginCompatibility { features: features.into(), ..Default::default() }));
            }
            let permissions = strings(p, "permissions");
            let namespace_access = strings(p, "namespace_access");
            if permissions.is_some() || namespace_access.is_some() {
                plugin.plugin_manifest__control =
                    Some(Box::new(PluginControl { permissions: slice(permissions), namespace_access: slice(namespace_access), ..Default::default() }));
            }
            plugin.services = (0..int(p, "services")).map(|i| PluginService { id: format!("s{i}"), ..Default::default() }).collect::<Vec<_>>().into();
            if let Some(GoValue::Array(objects)) = field(p, "objects") {
                plugin.objects = objects
                    .iter()
                    .map(|object| PluginObject {
                        id: "o".into(),
                        variants: (0..int(object, "variants"))
                            .map(|_| PluginObjectVariant { architecture: "amd64".into(), path: "x.o".into(), ..Default::default() })
                            .collect::<Vec<_>>()
                            .into(),
                        state_maps: strings(object, "state_policies")
                            .unwrap_or_default()
                            .into_iter()
                            .map(|policy| PluginObjectStateMap { name: "m".into(), policy, ..Default::default() })
                            .collect::<Vec<_>>()
                            .into(),
                        ..Default::default()
                    })
                    .collect::<Vec<_>>()
                    .into();
            }
            if let Some(GoValue::Array(hooks)) = field(p, "hooks") {
                plugin.hooks = hooks
                    .iter()
                    .map(|hook| PluginHook {
                        id: "h".into(),
                        engine: string(hook, "engine"),
                        stage: string(hook, "stage"),
                        binding_required: matches!(field(hook, "binding_required"), Some(GoValue::Bool(true))),
                        before: slice(strings(hook, "before")),
                        after: slice(strings(hook, "after")),
                        tc_fallback: string(hook, "tc_fallback"),
                        tc_egress: string(hook, "tc_egress"),
                        ..Default::default()
                    })
                    .collect::<Vec<_>>()
                    .into();
            }
            plugin.event_subscriptions = strings(p, "topics")
                .unwrap_or_default()
                .into_iter()
                .map(|topic| PluginEventSubscription { id: "e".into(), topic, ..Default::default() })
                .collect::<Vec<_>>()
                .into();
            result.features = plugin_required_host_features(&plugin).into();
        }
        "load_config" => {
            let l = field(case, "load").unwrap();
            let mut plugin = LoadedPlugin::default();
            plugin.plugin_manifest_id = string(l, "id");
            plugin.plugin_manifest__name = string(l, "name");
            plugin.plugin_manifest__version = string(l, "version");
            plugin.root_dir = string(l, "root");
            plugin.native_library_sha256 = string(l, "sha");
            if matches!(field(l, "control"), Some(GoValue::Bool(true))) {
                let mut net_access: GoSlice<PluginNetAccess> = GoSlice::nil();
                if let Some(raw) = field(l, "net_access") {
                    json::unmarshal(&json::marshal(raw).unwrap(), &mut net_access).unwrap();
                }
                plugin.plugin_manifest__control = Some(Box::new(PluginControl {
                    permissions: slice(strings(l, "permissions")),
                    net_access,
                    namespace_access: slice(strings(l, "namespace_access")),
                    ..Default::default()
                }));
            }
            let hooks = PluginNativeInstanceHooks { local_methods: strings(l, "local_methods"), ..Default::default() };
            result.json = String::from_utf8(plugin_native_load_config(&plugin, int(l, "instance") as u32, &hooks).unwrap()).unwrap();
        }
        "url" => match parse_go_url(&string(case, "url")) {
            Ok(url) => {
                result.url = Some(Box::new(UrlResult {
                    scheme: url.scheme.clone(),
                    opaque: url.opaque.clone(),
                    user: url.user.is_some(),
                    host: url.host.clone(),
                    hostname: url.hostname(),
                    port: url.port(),
                    path: url.path.clone(),
                    raw_query: url.raw_query.clone(),
                    fragment: url.fragment.clone(),
                    string: url.to_go_string(),
                    request_uri: url.request_uri(),
                }))
            }
            Err(err) => result.error = format!("{err:#}"),
        },
        "resolve" => match (parse_go_url(&string(case, "base")), parse_go_url(&string(case, "ref"))) {
            (Ok(base), Ok(reference)) => result.text = base.resolve_reference(&reference).to_go_string(),
            (Err(err), _) | (_, Err(err)) => result.error = format!("{err:#}"),
        },
        "http_validate" => {
            let h = field(case, "http").unwrap();
            let headers: BTreeMap<String, String> = match field(h, "headers") {
                Some(GoValue::Object(map)) => map.iter().map(|(key, value)| (key.clone(), value.sprint())).collect(),
                _ => BTreeMap::new(),
            };
            let mut req = PluginControlHTTPRequest {
                url: string(h, "url"),
                method: string(h, "method"),
                headers,
                timeout: Duration::from_millis(int(h, "timeout_ms").max(0) as u64),
                max_response_bytes: int(h, "max_response_bytes"),
                max_redirects: int(h, "max_redirects"),
                resolver_ip: veer_sys::goip::parse_ip(&string(h, "resolver_ip")),
                resolver_port: int(h, "resolver_port"),
                dns_transport: string(h, "dns_transport"),
                body: vec![0; int(h, "body_len") as usize],
                client_cert_pem: vec![0; int(h, "cert_len") as usize],
                ca_pem: vec![0; int(h, "ca_len") as usize],
                ..Default::default()
            };
            match validate_plugin_control_http_request(&mut req) {
                Ok(parsed) => {
                    let headers: BTreeMap<String, GoValue> = req.headers.iter().map(|(key, value)| (key.clone(), GoValue::String(value.clone()))).collect();
                    result.http = object(vec![
                        ("method", GoValue::String(req.method.clone())),
                        ("url", GoValue::String(parsed.to_go_string())),
                        ("hostname", GoValue::String(parsed.hostname())),
                        ("headers", GoValue::Object(headers)),
                        ("max_response_bytes", GoValue::Int(req.max_response_bytes)),
                        ("max_redirects", GoValue::Int(req.max_redirects)),
                        ("resolver_port", GoValue::Int(req.resolver_port)),
                        ("dns_transport", GoValue::String(req.dns_transport.clone())),
                        ("origin", GoValue::String(plugin_control_http_origin(&parsed))),
                        ("remote_port", GoValue::Int(plugin_control_http_remote_port(&parsed))),
                    ]);
                }
                Err(err) => result.error = format!("{err:#}"),
            }
        }
        "dns_validate" => {
            let d = field(case, "dns").unwrap();
            let mut req = PluginControlDNSRequest {
                name: string(d, "name"),
                record_type: string(d, "type"),
                service: string(d, "service"),
                protocol: string(d, "protocol"),
                timeout: Duration::from_millis(int(d, "timeout_ms").max(0) as u64),
                resolver_ip: veer_sys::goip::parse_ip(&string(d, "resolver_ip")),
                resolver_port: int(d, "resolver_port"),
                transport: string(d, "transport"),
                ..Default::default()
            };
            match validate_plugin_control_dns_request(&mut req) {
                Ok(()) => {
                    result.dns = object(vec![
                        ("name", GoValue::String(req.name.clone())),
                        ("type", GoValue::String(req.record_type.clone())),
                        ("service", GoValue::String(req.service.clone())),
                        ("protocol", GoValue::String(req.protocol.clone())),
                        ("resolver_port", GoValue::Int(req.resolver_port)),
                        ("transport", GoValue::String(req.transport.clone())),
                    ])
                }
                Err(err) => result.error = format!("{err:#}"),
            }
        }
        "response_object" => {
            let r = field(case, "response").unwrap();
            let headers: GoMap<String, Vec<String>> = match field(r, "headers") {
                Some(GoValue::Object(map)) => map.iter().map(|(key, value)| (key.clone(), strings(&GoValue::Object([("v".to_string(), value.clone())].into_iter().collect()), "v").unwrap_or_default())).collect(),
                _ => GoMap::nil(),
            };
            let response = PluginControlHTTPResponse {
                status_code: int(r, "status_code"),
                status: string(r, "status"),
                headers,
                body: unhex(&string(r, "body")),
                final_url: string(r, "final_url"),
                ..Default::default()
            };
            result.json = String::from_utf8(json::marshal(&plugin_control_http_response_object(&response)).unwrap()).unwrap();
        }
        "dns_sorted" => {
            let records: Vec<GoValue> = match field(case, "records") {
                Some(GoValue::Array(items)) => items
                    .iter()
                    .map(|item| match item {
                        GoValue::Object(map) => GoValue::Object(
                            map.iter()
                                .map(|(key, value)| match value {
                                    GoValue::Float(f) => (key.clone(), GoValue::Uint(*f as u64)),
                                    other => (key.clone(), other.clone()),
                                })
                                .collect(),
                        ),
                        other => other.clone(),
                    })
                    .collect(),
                _ => Vec::new(),
            };
            let sorted = sorted_plugin_control_dns_records(PluginControlDNSResponse { name: "n".into(), record_type: string(case, "type"), records, ..Default::default() });
            result.json = String::from_utf8(json::marshal(&GoValue::Array(sorted.records)).unwrap()).unwrap();
        }
        "dns_response" => {
            let records = (0..int(case, "count")).map(|_| GoValue::String("r".repeat(int(case, "size") as usize))).collect();
            if let Err(err) = validate_plugin_control_dns_response(&PluginControlDNSResponse { record_type: string(case, "type"), records, ..Default::default() }) {
                result.error = format!("{err:#}");
            }
        }
        "header_key" => result.text = canonical_header_key(&string(case, "key")),
        "bounded_error" => result.text = bounded_plugin_host_error(&string(case, "message")),
        other => panic!("unknown op {other}"),
    }
    result
}

#[test]
fn plugin_native_matches_go() {
    let cases: Vec<GoValue> = json::from_slice(CASES.as_bytes()).unwrap();
    let want: Vec<&str> = RESULTS.lines().collect();
    assert_eq!(want.len(), cases.len());
    let mut failures = Vec::new();
    for (i, (case, want)) in cases.iter().zip(want).enumerate() {
        let got = String::from_utf8(json::marshal(&run_case(case)).unwrap()).unwrap();
        if got != want {
            failures.push(format!("case {i}:\n  got  {got}\n  want {want}"));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}
