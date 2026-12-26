//! The commands that drive a running daemon (not in Go): `veer readonly`,
//! `veer api` and typed commands for the panel's objects, all over the
//! local API socket (crate::api_local) as root on the host. They are the
//! panel's API under another name: the same routes, checks and errors,
//! and read-only mode does not apply to them.

use std::collections::BTreeSet;
use std::io::{Read, Write};

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Map, Value};
use veer_gocompat::fmt::quote;
use veer_gocompat::strings::equal_fold;

use crate::api::stats::MAX_STATS_PAGE_SIZE;
use crate::api_local::local_api_socket_path;
use crate::api_read_only::{read_only_changed_by, read_read_only_file, record_active, unix_time_text, write_read_only_file, ReadOnlyRecord, ReadOnlyStatus, READ_ONLY_FILE_NAME, READ_ONLY_HEADER};

/// Where the drop watch is (crate::drop_watch).
const DROPS_PATH: &str = "/api/diagnostics/drops";

/// The first words this module handles.
pub const API_CLI_COMMANDS: &[&str] = &["readonly", "api", "rule", "site", "range", "egress-nat", "network", "reservation", "ipv6", "flows", "show", "drops"];

/// The longest pause `veer readonly off --for` takes.
pub const READ_ONLY_MAX_PAUSE_SECS: i64 = 7 * 24 * 3600;

// ---- arguments ----

const VALUE_FLAGS: &[&str] = &[
    "install-dir",
    "socket",
    "seconds",
    "data",
    "file",
    "set",
    "for",
    "level",
    "limit",
    "offset",
    "before-id",
    "groups",
    "client-ip",
    "client-mac",
    "rule-id",
    "egress-id",
    "in-interface",
    "in-ifindex",
    "repository",
    "name",
    "metadata-url",
    "targets-url",
    "channel",
    "root",
];
const SWITCH_FLAGS: &[&str] = &["json", "help", "disabled", "yes", "remember-publisher", "purge-data", "force"];

/// Flags anywhere among the arguments: `--name value`, `--name=value`,
/// `-name`, `-d` (`--data`) and `-f` (`--file`); `--` ends them.
#[derive(Debug, Default)]
pub struct CliArgs {
    pub positional: Vec<String>,
    values: Vec<(String, String)>,
    switches: BTreeSet<String>,
}

impl CliArgs {
    pub fn parse(args: &[String]) -> Result<CliArgs> {
        let mut out = CliArgs::default();
        let mut i = 0;
        let mut flags_done = false;
        while i < args.len() {
            let arg = &args[i];
            i += 1;
            if flags_done || arg == "-" || !arg.starts_with('-') {
                out.positional.push(arg.clone());
                continue;
            }
            if arg == "--" {
                flags_done = true;
                continue;
            }
            let body = arg.trim_start_matches('-');
            let (name, inline) = match body.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (body, None),
            };
            let name = match name {
                "d" => "data",
                "f" => "file",
                "h" => "help",
                "y" => "yes",
                other => other,
            };
            if SWITCH_FLAGS.contains(&name) {
                if inline.is_some() {
                    bail!("flag --{name} takes no value");
                }
                out.switches.insert(name.to_string());
            } else if VALUE_FLAGS.contains(&name) {
                let value = match inline {
                    Some(value) => value,
                    None => {
                        let Some(value) = args.get(i) else { bail!("flag --{name} needs a value") };
                        i += 1;
                        value.clone()
                    }
                };
                out.values.push((name.to_string(), value));
            } else {
                bail!("unknown flag {}", quote(arg));
            }
        }
        Ok(out)
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.values.iter().rev().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub fn values(&self, name: &str) -> Vec<&str> {
        self.values.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str()).collect()
    }

    pub fn switch(&self, name: &str) -> bool {
        self.switches.contains(name)
    }

    fn arg(&self, index: usize, what: &str) -> Result<&str> {
        self.positional.get(index).map(String::as_str).ok_or_else(|| anyhow!("{what} is required"))
    }

    fn no_more_args(&self, used: usize) -> Result<()> {
        match self.positional.get(used) {
            Some(extra) => Err(anyhow!("unexpected argument {}", quote(extra))),
            None => Ok(()),
        }
    }

    /// Only these value flags (and the connection flags) may be set.
    fn only(&self, allowed: &[&str]) -> Result<()> {
        for (name, _) in &self.values {
            if !matches!(name.as_str(), "install-dir" | "socket") && !allowed.contains(&name.as_str()) {
                bail!("flag --{name} does not apply here");
            }
        }
        // The other switches change nothing where they mean nothing; this
        // one asks for something that would not happen.
        if self.switch("disabled") && !allowed.contains(&"disabled") {
            bail!("flag --disabled does not apply here");
        }
        Ok(())
    }
}

// ---- the transport ----

/// One HTTP response.
#[derive(Debug, Clone, Default)]
pub struct ApiResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ApiResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// How a command reaches the daemon.
pub trait ApiTransport {
    fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<ApiResponse>;
}

/// HTTP/1.1 over the local API socket, one connection per request.
pub struct UnixSocketTransport {
    pub path: String,
}

impl ApiTransport for UnixSocketTransport {
    #[cfg(target_os = "linux")]
    fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<ApiResponse> {
        use std::os::unix::net::UnixStream;
        let mut stream = UnixStream::connect(&self.path).map_err(|err| {
            let hint = match err.kind() {
                std::io::ErrorKind::PermissionDenied => "run it as root",
                _ => "is the Veer service running, and is it this version?",
            };
            anyhow!("cannot reach the Veer daemon at {}: {} ({hint})", self.path, veer_gocompat::os::io_text(&err))
        })?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(330)))?;
        let body = body.unwrap_or_default();
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: veer-cli\r\nConnection: close\r\nAccept: application/json\r\n");
        if !body.is_empty() || !matches!(method, "GET" | "HEAD") {
            request.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        let mut data = request.into_bytes();
        data.extend_from_slice(body);
        stream.write_all(&data)?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|err| anyhow!("read the daemon's response: {}", veer_gocompat::os::io_text(&err)))?;
        parse_http_response(&raw)
    }

    #[cfg(not(target_os = "linux"))]
    fn call(&self, _method: &str, _path: &str, _body: Option<&[u8]>) -> Result<ApiResponse> {
        Err(anyhow!("the local API socket {} needs Linux", self.path))
    }
}

/// Parses an HTTP/1.1 response read to the end of the connection.
pub fn parse_http_response(raw: &[u8]) -> Result<ApiResponse> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("the daemon closed the connection without a response"))?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|_| anyhow!("invalid response header"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|code| code.parse().ok()).ok_or_else(|| anyhow!("invalid status line {}", quote(status_line)))?;
    let headers: Vec<(String, String)> = lines.filter_map(|line| line.split_once(':')).map(|(n, v)| (n.trim().to_string(), v.trim().to_string())).collect();
    let mut response = ApiResponse { status, headers, body: Vec::new() };
    let rest = &raw[split + 4..];
    if response.header("Transfer-Encoding").is_some_and(|te| te.eq_ignore_ascii_case("chunked")) {
        response.body = decode_chunked(rest)?;
    } else if let Some(length) = response.header("Content-Length").and_then(|v| v.parse::<usize>().ok()) {
        if rest.len() < length {
            bail!("the response body is {} bytes, not {length}", rest.len());
        }
        response.body = rest[..length].to_vec();
    } else {
        response.body = rest.to_vec();
    }
    Ok(response)
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n").ok_or_else(|| anyhow!("truncated chunked body"))?;
        let size_text = std::str::from_utf8(&data[..line_end]).unwrap_or("");
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("").trim(), 16).map_err(|_| anyhow!("invalid chunk size"))?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 {
            bail!("truncated chunked body");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

/// The socket of `--socket`, or `api.sock` in `--install-dir` (default:
/// the directory of this binary, like the other commands).
fn socket_transport(args: &CliArgs) -> Result<UnixSocketTransport> {
    if let Some(path) = args.value("socket") {
        return Ok(UnixSocketTransport { path: path.to_string() });
    }
    let (_, dir) = crate::kernel_module_cli::kernel_helper_cli_install_dir(args.value("install-dir").unwrap_or(""))?;
    Ok(UnixSocketTransport { path: local_api_socket_path(&dir) })
}

// ---- calls and output ----

struct Client<'a> {
    transport: &'a dyn ApiTransport,
}

impl Client<'_> {
    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<ApiResponse> {
        let body = body.map(serde_json::to_vec).transpose()?;
        self.transport.call(method, path, body.as_deref())
    }

    /// The JSON answer of a successful call; an error with the daemon's
    /// message otherwise.
    fn json(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let response = self.call(method, path, body)?;
        if response.status >= 400 {
            return Err(api_error(method, path, &response));
        }
        if response.body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response.body).map_err(|err| anyhow!("{method} {path}: the answer is not JSON: {err}"))
    }
}

fn api_error(method: &str, path: &str, response: &ApiResponse) -> anyhow::Error {
    let text = String::from_utf8_lossy(&response.body).trim().to_string();
    let message = serde_json::from_str::<Value>(&text).ok().and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string)).unwrap_or(text);
    anyhow!("{method} {path}: {message} (HTTP {})", response.status)
}

fn print_json(out: &mut dyn Write, value: &Value) -> Result<()> {
    writeln!(out, "{}", serde_json::to_string_pretty(value)?)?;
    Ok(())
}

fn print_table(out: &mut dyn Write, headers: &[&str], rows: &[Vec<String>]) -> Result<()> {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count());
        }
    }
    let line = |cells: Vec<&str>| -> String {
        let last = cells.len().saturating_sub(1);
        let mut text = String::new();
        for (i, cell) in cells.iter().enumerate() {
            text.push_str(cell);
            if i < last {
                text.push_str(&" ".repeat(widths[i] - cell.chars().count() + 2));
            }
        }
        text
    };
    writeln!(out, "{}", line(headers.to_vec()))?;
    for row in rows {
        writeln!(out, "{}", line(row.iter().map(String::as_str).collect()))?;
    }
    Ok(())
}

/// A field as text: "" for null or missing.
fn text(v: &Value, field: &str) -> String {
    match v.get(field) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

fn or_dash(s: String) -> String {
    if s.is_empty() {
        "-".to_string()
    } else {
        s
    }
}

fn on_off(v: &Value) -> String {
    match v.get("enabled").and_then(Value::as_bool) {
        Some(true) => "on".into(),
        Some(false) => "off".into(),
        None => "-".into(),
    }
}

fn endpoint(ip: String, port: String) -> String {
    let ip = if ip.is_empty() { "*".to_string() } else { ip };
    if port.is_empty() || port == "0" {
        ip
    } else if ip.contains(':') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

fn with_interface(text_value: String, interface: String) -> String {
    if interface.is_empty() {
        text_value
    } else {
        format!("{text_value} @{interface}")
    }
}

/// The records of a list answer: an array, or the array in an object.
fn records(value: Value) -> Vec<Value> {
    match value {
        Value::Array(items) => items,
        Value::Object(mut map) => {
            for key in ["items", "records", "data", "plugins", "logs"] {
                if let Some(Value::Array(items)) = map.remove(key) {
                    return items;
                }
            }
            Vec::new()
        }
        _ => Vec::new(),
    }
}

/// Reads `-f FILE` (or `-` for standard input) and `-d JSON` as one JSON
/// value; None when neither is given.
fn input_json(args: &CliArgs, stdin: &mut dyn Read) -> Result<Option<Value>> {
    let data = match (args.value("data"), args.value("file")) {
        (Some(_), Some(_)) => bail!("give --data or --file, not both"),
        (Some(data), None) => {
            if let Some(path) = data.strip_prefix('@') {
                read_input_file(path, stdin)?
            } else if data == "-" {
                read_input_file("-", stdin)?
            } else {
                data.as_bytes().to_vec()
            }
        }
        (None, Some(path)) => read_input_file(path, stdin)?,
        (None, None) => return Ok(None),
    };
    serde_json::from_slice(&data).map(Some).map_err(|err| anyhow!("the input is not JSON: {err}"))
}

fn read_input_file(path: &str, stdin: &mut dyn Read) -> Result<Vec<u8>> {
    if path == "-" {
        let mut data = Vec::new();
        stdin.read_to_end(&mut data)?;
        return Ok(data);
    }
    std::fs::read(path).map_err(|err| anyhow!(veer_gocompat::os::path_error("open", path, &err)))
}

/// Query string escaping for the few values commands put in URLs.
fn query_escape(value: &str) -> String {
    let mut out = String::new();
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn path_segment(value: &str, what: &str) -> Result<String> {
    if value.is_empty() || value.contains('/') || value == "." || value == ".." {
        bail!("invalid {what} {}", quote(value));
    }
    Ok(query_escape(value))
}

// ---- the panel's objects ----

struct Kind {
    noun: &'static str,
    path: &'static str,
    /// The object's fields (what update sends back).
    fields: &'static [&'static str],
    /// Fields whose `--set` value is taken as text, never as JSON.
    strings: &'static [&'static str],
    headers: &'static [&'static str],
    row: fn(&Value) -> Vec<String>,
    /// `POST <path>/enabled?id=&enabled=`.
    enabled_endpoint: bool,
    /// `POST <path>/toggle?id=`. The API of such an object only turns it on
    /// and off through these routes: it is created enabled, and an update
    /// keeps the stored state whatever `enabled` says.
    toggle: bool,
    /// The fields of a working `add`, for the usage.
    example: &'static [&'static str],
}

const RULE: Kind = Kind {
    noun: "rule",
    path: "/api/rules",
    fields: &["id", "in_interface", "in_ip", "in_port", "out_interface", "out_ip", "out_source_ip", "out_port", "protocol", "remark", "tag", "enabled", "transparent", "engine_preference"],
    strings: &["in_interface", "in_ip", "out_interface", "out_ip", "out_source_ip", "protocol", "remark", "tag", "engine_preference"],
    headers: &["ID", "ON", "PROTO", "IN", "OUT", "TAG", "STATUS", "REMARK"],
    row: |v| {
        vec![
            text(v, "id"),
            on_off(v),
            or_dash(text(v, "protocol")),
            with_interface(endpoint(text(v, "in_ip"), text(v, "in_port")), text(v, "in_interface")),
            with_interface(endpoint(text(v, "out_ip"), text(v, "out_port")), text(v, "out_interface")),
            or_dash(text(v, "tag")),
            or_dash(text(v, "status")),
            text(v, "remark"),
        ]
    },
    enabled_endpoint: true,
    toggle: true,
    example: &["in_ip=0.0.0.0", "in_port=8080", "out_ip=192.0.2.10", "out_port=80"],
};

const SITE: Kind = Kind {
    noun: "site",
    path: "/api/sites",
    fields: &["id", "domain", "listen_ip", "listen_interface", "backend_ip", "backend_source_ip", "backend_http_port", "backend_https_port", "quic", "tag", "enabled", "transparent"],
    strings: &["domain", "listen_ip", "listen_interface", "backend_ip", "backend_source_ip", "tag"],
    headers: &["ID", "ON", "DOMAIN", "LISTEN", "BACKEND", "HTTP", "HTTPS", "TAG", "STATUS"],
    row: |v| {
        vec![
            text(v, "id"),
            on_off(v),
            text(v, "domain"),
            with_interface(or_dash(text(v, "listen_ip")), text(v, "listen_interface")),
            text(v, "backend_ip"),
            or_dash(text(v, "backend_http_port")),
            or_dash(text(v, "backend_https_port")),
            or_dash(text(v, "tag")),
            or_dash(text(v, "status")),
        ]
    },
    enabled_endpoint: true,
    toggle: true,
    example: &["domain=www.example.org", "backend_ip=192.0.2.10", "backend_http_port=80"],
};

const RANGE: Kind = Kind {
    noun: "range",
    path: "/api/ranges",
    fields: &["id", "in_interface", "in_ip", "start_port", "end_port", "out_interface", "out_ip", "out_source_ip", "out_start_port", "protocol", "remark", "tag", "enabled", "transparent"],
    strings: &["in_interface", "in_ip", "out_interface", "out_ip", "out_source_ip", "protocol", "remark", "tag"],
    headers: &["ID", "ON", "PROTO", "IN", "OUT", "TAG", "STATUS", "REMARK"],
    row: |v| {
        let ports = format!("{}-{}", text(v, "start_port"), text(v, "end_port"));
        vec![
            text(v, "id"),
            on_off(v),
            or_dash(text(v, "protocol")),
            with_interface(endpoint(text(v, "in_ip"), ports), text(v, "in_interface")),
            with_interface(endpoint(text(v, "out_ip"), text(v, "out_start_port")), text(v, "out_interface")),
            or_dash(text(v, "tag")),
            or_dash(text(v, "status")),
            text(v, "remark"),
        ]
    },
    enabled_endpoint: false,
    toggle: true,
    example: &["in_ip=0.0.0.0", "start_port=10000", "end_port=10010", "out_ip=192.0.2.10"],
};

const EGRESS_NAT: Kind = Kind {
    noun: "egress-nat",
    path: "/api/egress-nats",
    fields: &["id", "parent_interface", "child_interface", "out_interface", "out_source_ip", "protocol", "nat_type", "redirect_mode", "enabled"],
    strings: &["parent_interface", "child_interface", "out_interface", "out_source_ip", "protocol", "nat_type", "redirect_mode"],
    headers: &["ID", "ON", "PARENT", "CHILD", "OUT", "SOURCE", "PROTO", "TYPE", "STATUS"],
    row: |v| {
        vec![
            text(v, "id"),
            on_off(v),
            or_dash(text(v, "parent_interface")),
            or_dash(text(v, "child_interface")),
            or_dash(text(v, "out_interface")),
            or_dash(text(v, "out_source_ip")),
            or_dash(text(v, "protocol")),
            or_dash(text(v, "nat_type")),
            or_dash(text(v, "status")),
        ]
    },
    enabled_endpoint: false,
    toggle: true,
    example: &["parent_interface=br-lan", "out_interface=eth0"],
};

const NETWORK: Kind = Kind {
    noun: "network",
    path: "/api/managed-networks",
    fields: &[
        "id",
        "name",
        "bridge_mode",
        "bridge",
        "bridge_mtu",
        "bridge_vlan_aware",
        "uplink_interface",
        "ipv4_enabled",
        "ipv4_cidr",
        "ipv4_gateway",
        "ipv4_pool_start",
        "ipv4_pool_end",
        "ipv4_dns_servers",
        "ipv6_enabled",
        "ipv6_parent_interface",
        "ipv6_parent_prefix",
        "ipv6_assignment_mode",
        "auto_egress_nat",
        "remark",
        "enabled",
    ],
    strings: &[
        "name",
        "bridge_mode",
        "bridge",
        "uplink_interface",
        "ipv4_cidr",
        "ipv4_gateway",
        "ipv4_pool_start",
        "ipv4_pool_end",
        "ipv4_dns_servers",
        "ipv6_parent_interface",
        "ipv6_parent_prefix",
        "ipv6_assignment_mode",
        "remark",
    ],
    headers: &["ID", "ON", "NAME", "BRIDGE", "UPLINK", "IPV4", "IPV6", "REMARK"],
    row: |v| {
        let ipv4 = if v.get("ipv4_enabled").and_then(Value::as_bool) == Some(true) { text(v, "ipv4_cidr") } else { String::new() };
        let ipv6 = if v.get("ipv6_enabled").and_then(Value::as_bool) == Some(true) { text(v, "ipv6_assignment_mode") } else { String::new() };
        vec![text(v, "id"), on_off(v), text(v, "name"), or_dash(text(v, "bridge")), or_dash(text(v, "uplink_interface")), or_dash(ipv4), or_dash(ipv6), text(v, "remark")]
    },
    enabled_endpoint: false,
    toggle: true,
    example: &["name=lab", "bridge=br-lab", "ipv4_enabled=true", "ipv4_cidr=192.0.2.1/24"],
};

const RESERVATION: Kind = Kind {
    noun: "reservation",
    path: "/api/managed-network-reservations",
    fields: &["id", "managed_network_id", "mac_address", "ipv4_address", "remark"],
    strings: &["mac_address", "ipv4_address", "remark"],
    headers: &["ID", "NETWORK", "MAC", "IPV4", "REMARK"],
    row: |v| vec![text(v, "id"), text(v, "managed_network_id"), text(v, "mac_address"), text(v, "ipv4_address"), text(v, "remark")],
    enabled_endpoint: false,
    toggle: false,
    example: &["managed_network_id=1", "mac_address=02:00:00:00:00:01", "ipv4_address=192.0.2.10"],
};

const IPV6: Kind = Kind {
    noun: "ipv6",
    path: "/api/ipv6-assignments",
    fields: &["id", "parent_interface", "target_interface", "parent_prefix", "assigned_prefix", "address", "prefix_len", "remark", "enabled"],
    strings: &["parent_interface", "target_interface", "parent_prefix", "assigned_prefix", "address", "remark"],
    headers: &["ID", "ON", "PARENT", "TARGET", "PREFIX", "ADDRESS", "STATUS", "REMARK"],
    row: |v| {
        vec![
            text(v, "id"),
            on_off(v),
            or_dash(text(v, "parent_interface")),
            or_dash(text(v, "target_interface")),
            or_dash(text(v, "assigned_prefix")),
            or_dash(text(v, "address")),
            or_dash(text(v, "runtime_status")),
            text(v, "remark"),
        ]
    },
    enabled_endpoint: false,
    toggle: false,
    example: &["parent_interface=eth0", "target_interface=br-lab", "parent_prefix=2001:db8::/56", "assigned_prefix=2001:db8:0:1::/64"],
};

const KINDS: &[&Kind] = &[&RULE, &SITE, &RANGE, &EGRESS_NAT, &NETWORK, &RESERVATION, &IPV6];

fn kind(noun: &str) -> Option<&'static Kind> {
    KINDS.iter().copied().find(|k| k.noun == noun)
}

fn parse_id(text_value: &str, kind: &Kind) -> Result<i64> {
    text_value.parse::<i64>().ok().filter(|id| *id > 0).ok_or_else(|| anyhow!("invalid {} id {}", kind.noun, quote(text_value)))
}

fn find_record(client: &Client, kind: &Kind, id: i64) -> Result<Value> {
    let list = records(client.json("GET", kind.path, None)?);
    list.into_iter().find(|v| v.get("id").and_then(Value::as_i64) == Some(id)).ok_or_else(|| anyhow!("{} {id} not found", kind.noun))
}

/// Applies `--set field=value` to `object`.
fn apply_sets(kind: &Kind, object: &mut Map<String, Value>, sets: &[&str]) -> Result<()> {
    for set in sets {
        let Some((field, value)) = set.split_once('=') else { bail!("--set wants field=value, not {}", quote(set)) };
        let field = field.trim();
        if field == "id" {
            bail!("the id cannot be set");
        }
        if !kind.fields.contains(&field) {
            bail!("{} has no field {} (fields: {})", kind.noun, quote(field), kind.fields[1..].join(", "));
        }
        let value = if kind.strings.contains(&field) {
            Value::String(value.to_string())
        } else {
            serde_json::from_str(value).map_err(|_| anyhow!("--set {field}: {} is not a JSON value (true, false, a number)", quote(value)))?
        };
        object.insert(field.to_string(), value);
    }
    Ok(())
}

fn object_input(args: &CliArgs, stdin: &mut dyn Read) -> Result<Map<String, Value>> {
    match input_json(args, stdin)? {
        None => Ok(Map::new()),
        Some(Value::Object(map)) => Ok(map),
        Some(_) => bail!("the input must be a JSON object"),
    }
}

/// `object` with `fields` in their own spelling. The API takes them in any
/// case, so `Enabled` would get past what is done with `enabled` here.
fn own_names(object: Map<String, Value>, fields: &[&str]) -> Result<Map<String, Value>> {
    let mut out = Map::new();
    for (name, value) in object {
        let name = fields.iter().chain(&["id"]).find(|field| equal_fold(field, &name)).map_or(name, |field| field.to_string());
        if out.contains_key(&name) {
            bail!("{} is there twice", quote(&name));
        }
        out.insert(name, value);
    }
    Ok(out)
}

const RULE_BATCH_FIELDS: &[&str] = &["create", "update", "delete_ids", "set_enabled"];

/// A rule batch that does what it says: the API ignores `enabled` in a rule
/// to create or to update. The first is refused; the second goes to
/// `set_enabled`, which the API applies together with the rest.
fn rule_batch(kind: &Kind, body: Map<String, Value>) -> Result<Value> {
    let mut body = own_names(body, RULE_BATCH_FIELDS)?;
    for rule in objects(body.get_mut("create")) {
        *rule = own_names(std::mem::take(rule), kind.fields)?;
        if enabled_input(kind, rule)? == Some(false) {
            bail!("a rule is always added enabled: leave \"enabled\" out of \"create\", then run veer rule disable ID");
        }
    }
    let mut switches = Vec::new();
    for rule in objects(body.get_mut("update")) {
        *rule = own_names(std::mem::take(rule), kind.fields)?;
        if let Some(want) = enabled_input(kind, rule)? {
            rule.remove("enabled");
            switches.push((rule.get("id").cloned().unwrap_or_default(), want));
        }
    }
    let mut given = Vec::new();
    for switch in objects(body.get_mut("set_enabled")) {
        *switch = own_names(std::mem::take(switch), &["enabled"])?;
        given.push((switch.get("id").cloned().unwrap_or_default(), switch.get("enabled") == Some(&Value::Bool(true))));
    }
    for (id, want) in switches {
        match given.iter().find(|(other, _)| *other == id) {
            Some((_, same)) if *same == want => {}
            Some(_) => bail!("\"update\" and \"set_enabled\" disagree about rule {id}"),
            None => {
                let list = body.entry("set_enabled").or_insert_with(|| json!([]));
                if list.is_null() {
                    *list = json!([]);
                }
                let Some(list) = list.as_array_mut() else { bail!("\"set_enabled\" must be a list") };
                list.push(json!({"id": id, "enabled": want}));
            }
        }
    }
    Ok(Value::Object(body))
}

/// The objects of a JSON list; what else is there is for the API to refuse.
fn objects(list: Option<&mut Value>) -> impl Iterator<Item = &mut Map<String, Value>> {
    list.and_then(Value::as_array_mut).into_iter().flatten().filter_map(Value::as_object_mut)
}

fn run_kind(kind: &Kind, args: &CliArgs, client: &Client, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    let sub = args.positional.first().map(String::as_str).unwrap_or("list");
    match sub {
        "list" | "ls" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            let value = client.json("GET", kind.path, None)?;
            if args.switch("json") {
                return print_json(out, &value);
            }
            let rows: Vec<Vec<String>> = records(value).iter().map(kind.row).collect();
            print_table(out, kind.headers, &rows)
        }
        "show" | "get" => {
            args.only(&[])?;
            args.no_more_args(2)?;
            let id = parse_id(args.arg(1, "the id")?, kind)?;
            print_json(out, &find_record(client, kind, id)?)
        }
        "add" | "create" => {
            args.only(&["data", "file", "set"])?;
            args.no_more_args(1)?;
            let mut object = own_names(object_input(args, stdin)?, kind.fields)?;
            object.remove("id");
            apply_sets(kind, &mut object, &args.values("set"))?;
            if object.is_empty() {
                bail!("nothing to add: give --set field=value or --file");
            }
            match enabled_input(kind, &object)? {
                Some(false) if kind.toggle => bail!("a {0} is always added enabled: leave \"enabled\" out, then run veer {0} disable ID", kind.noun),
                None if !kind.toggle && kind.fields.contains(&"enabled") => {
                    object.insert("enabled".into(), Value::Bool(true));
                }
                _ => {}
            }
            let created = client.json("POST", kind.path, Some(&Value::Object(object)))?;
            report_change(out, args, &created, &format!("added {}", kind.noun))
        }
        "update" | "set" | "edit" => {
            args.only(&["data", "file", "set"])?;
            args.no_more_args(2)?;
            let id = parse_id(args.arg(1, "the id")?, kind)?;
            let current = find_record(client, kind, id)?;
            let mut changes = own_names(object_input(args, stdin)?, kind.fields)?;
            changes.remove("id");
            apply_sets(kind, &mut changes, &args.values("set"))?;
            if changes.is_empty() {
                bail!("nothing to change: give --set field=value or --file");
            }
            let mut switch = enabled_input(kind, &changes)?;
            if kind.toggle {
                changes.remove("enabled");
                switch = switch.filter(|want| current.get("enabled").and_then(Value::as_bool) != Some(*want));
            } else {
                switch = None;
            }
            // Off before the other changes and on after them: what is
            // switched on or off never runs with half of an update.
            if switch == Some(false) {
                set_enabled(kind, client, id, false)?;
            }
            let mut answer = Value::Null;
            if !changes.is_empty() {
                let mut object: Map<String, Value> = kind.fields.iter().filter_map(|f| current.get(*f).map(|v| (f.to_string(), v.clone()))).collect();
                object.extend(changes);
                object.insert("id".into(), Value::from(id));
                answer = client.json("PUT", kind.path, Some(&Value::Object(object))).map_err(|err| match switch {
                    Some(false) => anyhow!("{} {id} is disabled now, but its other fields did not change: {err:#}", kind.noun),
                    _ => err,
                })?;
                if switch == Some(true) {
                    set_enabled(kind, client, id, true).map_err(|err| anyhow!("{} {id} is updated, but still disabled: {err:#}", kind.noun))?;
                }
            } else if switch == Some(true) {
                set_enabled(kind, client, id, true)?;
            }
            if args.switch("json") && (switch.is_some() || answer.is_null()) {
                answer = find_record(client, kind, id)?;
            }
            report_change(out, args, &answer, &format!("updated {} {id}", kind.noun))
        }
        "delete" | "rm" | "remove" => {
            args.only(&[])?;
            args.no_more_args(2)?;
            let id = parse_id(args.arg(1, "the id")?, kind)?;
            let answer = client.json("DELETE", &format!("{}?id={id}", kind.path), None)?;
            report_change(out, args, &answer, &format!("deleted {} {id}", kind.noun))
        }
        "enable" | "disable" => {
            args.only(&[])?;
            args.no_more_args(2)?;
            let id = parse_id(args.arg(1, "the id")?, kind)?;
            let want = sub == "enable";
            set_enabled(kind, client, id, want)?;
            report_change(out, args, &Value::Null, &format!("{} {} {id}", if want { "enabled" } else { "disabled" }, kind.noun))
        }
        "toggle" if kind.toggle => {
            args.only(&[])?;
            args.no_more_args(2)?;
            let id = parse_id(args.arg(1, "the id")?, kind)?;
            let answer = client.json("POST", &format!("{}/toggle?id={id}", kind.path), None)?;
            report_change(out, args, &answer, &format!("toggled {} {id}", kind.noun))
        }
        "validate" if kind.noun == "rule" => {
            args.only(&["data", "file", "set"])?;
            args.no_more_args(1)?;
            let object = object_input(args, stdin)?;
            // A batch as it is; one rule as a rule to create (or to update,
            // with an id).
            let body = if object.keys().any(|key| RULE_BATCH_FIELDS.iter().any(|field| equal_fold(field, key))) {
                if !args.values("set").is_empty() {
                    bail!("--set goes with one rule, not a batch");
                }
                object
            } else {
                let mut object = own_names(object, kind.fields)?;
                apply_sets(kind, &mut object, &args.values("set"))?;
                let op = if object.contains_key("id") { "update" } else { "create" };
                Map::from_iter([(op.to_string(), json!([object]))])
            };
            let body = rule_batch(kind, body)?;
            // The answer is a 200 either way; a script goes by the exit code.
            let answer = client.json("POST", "/api/rules/validate", Some(&body))?;
            print_json(out, &answer)?;
            if answer.get("valid").and_then(Value::as_bool) != Some(true) {
                bail!("not valid: {}", or_dash(text(&answer, "error")));
            }
            Ok(())
        }
        "batch" if kind.noun == "rule" => {
            args.only(&["data", "file"])?;
            args.no_more_args(1)?;
            let body = object_input(args, stdin)?;
            if body.is_empty() {
                bail!("rule batch reads its operations from --file or --data");
            }
            let body = rule_batch(kind, body)?;
            print_json(out, &client.json("POST", "/api/rules/batch", Some(&body))?)
        }
        "candidates" if kind.noun == "reservation" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            print_json(out, &client.json("GET", "/api/managed-network-reservation-candidates", None)?)
        }
        "status" if kind.noun == "network" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            print_json(out, &client.json("GET", "/api/managed-networks/runtime-status", None)?)
        }
        "reload" | "repair" if kind.noun == "network" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            let path = if sub == "reload" { "/api/managed-networks/reload-runtime" } else { "/api/managed-networks/repair" };
            print_json(out, &client.json("POST", path, Some(&json!({})))?)
        }
        "persist-bridge" if kind.noun == "network" => {
            args.only(&[])?;
            args.no_more_args(2)?;
            let id = parse_id(args.arg(1, "the id")?, kind)?;
            print_json(out, &client.json("POST", &format!("/api/managed-networks/persist-bridge?id={id}"), None)?)
        }
        other => bail!("unknown {} command {} (see veer {} help)", kind.noun, quote(other), kind.noun),
    }
}

/// The `enabled` of an object to add or of the fields to change.
fn enabled_input(kind: &Kind, object: &Map<String, Value>) -> Result<Option<bool>> {
    match object.get("enabled") {
        Some(Value::Bool(want)) if kind.fields.contains(&"enabled") => Ok(Some(*want)),
        Some(_) if kind.fields.contains(&"enabled") => bail!("enabled is true or false"),
        _ => Ok(None),
    }
}

/// Turns an object on or off with what its API offers.
fn set_enabled(kind: &Kind, client: &Client, id: i64, want: bool) -> Result<()> {
    if kind.enabled_endpoint {
        client.json("POST", &format!("{}/enabled?id={id}&enabled={want}", kind.path), None)?;
        return Ok(());
    }
    let current = find_record(client, kind, id)?;
    if current.get("enabled").and_then(Value::as_bool) == Some(want) {
        return Ok(());
    }
    if kind.toggle {
        client.json("POST", &format!("{}/toggle?id={id}", kind.path), None)?;
        return Ok(());
    }
    if !kind.fields.contains(&"enabled") {
        bail!("a {} cannot be turned on or off", kind.noun);
    }
    let mut object: Map<String, Value> = kind.fields.iter().filter_map(|f| current.get(*f).map(|v| (f.to_string(), v.clone()))).collect();
    object.insert("enabled".into(), Value::Bool(want));
    client.json("PUT", kind.path, Some(&Value::Object(object)))?;
    Ok(())
}

fn report_change(out: &mut dyn Write, args: &CliArgs, answer: &Value, summary: &str) -> Result<()> {
    if args.switch("json") {
        return print_json(out, answer);
    }
    match answer.get("id").and_then(Value::as_i64) {
        Some(id) if summary.starts_with("added") => writeln!(out, "{summary} {id}")?,
        _ => writeln!(out, "{summary}")?,
    }
    Ok(())
}

// ---- the other commands ----

fn run_raw_api(args: &CliArgs, client: &Client, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    args.only(&["data", "file"])?;
    let (method, path) = match args.positional.as_slice() {
        [path] => ("GET".to_string(), path.clone()),
        [method, path] => (method.to_ascii_uppercase(), path.clone()),
        _ => bail!("usage: veer api [METHOD] PATH [--data JSON|@FILE|-]"),
    };
    if !path.starts_with('/') {
        bail!("the path must start with /, as in /api/rules");
    }
    let body = input_json(args, stdin)?;
    let response = client.call(&method, &path, body.as_ref())?;
    if response.status >= 400 {
        return Err(api_error(&method, &path, &response));
    }
    match serde_json::from_slice::<Value>(&response.body) {
        Ok(value) => print_json(out, &value),
        Err(_) => {
            out.write_all(&response.body)?;
            Ok(())
        }
    }
}

fn run_show(args: &CliArgs, client: &Client, out: &mut dyn Write) -> Result<()> {
    args.only(&["groups"])?;
    let what = args.arg(0, "what to show (see veer show help)")?;
    let path = match what {
        "interfaces" => "/api/interfaces".to_string(),
        "host-network" => "/api/host-network".to_string(),
        "tags" => "/api/tags".to_string(),
        "workers" => "/api/workers".to_string(),
        "runtime" => "/api/kernel/runtime".to_string(),
        "kernel-memory" => "/api/kernel/memory".to_string(),
        "egress-targets" => "/api/egress-targets".to_string(),
        "devices" => "/api/devices".to_string(),
        "conns" => "/api/stats/current-conns".to_string(),
        "accounting" => match args.value("groups") {
            Some(groups) => format!("/api/dataplane/accounting?groups={}", query_escape(groups)),
            None => "/api/dataplane/accounting".to_string(),
        },
        "latency" => "/api/dataplane/latency".to_string(),
        "stats" => {
            let of = args.arg(1, "what to show stats of (rules, sites, ranges, egress-nats)")?;
            match of {
                "sites" => "/api/sites/stats".to_string(),
                "rules" | "ranges" | "egress-nats" => format!("/api/{of}/stats?page_size={MAX_STATS_PAGE_SIZE}"),
                other => bail!("no stats for {}", quote(other)),
            }
        }
        "plugin-sdk-contract" => "/api/plugin-sdk-contract".to_string(),
        other => bail!("unknown thing to show {} (see veer show help)", quote(other)),
    };
    args.no_more_args(if what == "stats" { 2 } else { 1 })?;
    let mut view = client.json("GET", &path, None)?;
    // Statistics come in pages. One past the end, after entries went, is
    // answered with the last page.
    for page in 2.. {
        let total = view.get("total").and_then(Value::as_u64).unwrap_or(0) as usize;
        let Some(items) = view.get_mut("items").and_then(Value::as_array_mut).filter(|items| what == "stats" && items.len() < total) else { break };
        let more = client.json("GET", &format!("{path}&page={page}"), None)?;
        match more.get("items").and_then(Value::as_array) {
            Some(next) if !next.is_empty() && more.get("page").and_then(Value::as_u64) == Some(page) => items.extend(next.iter().cloned()),
            _ => break,
        }
    }
    print_json(out, &view)
}

/// Watches packet drops and prints them once the watch is over.
fn run_drops(args: &CliArgs, client: &Client, out: &mut dyn Write) -> Result<()> {
    args.only(&["seconds"])?;
    args.no_more_args(0)?;
    let mut body = Map::new();
    if let Some(seconds) = args.value("seconds") {
        let seconds = seconds.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(|| anyhow!("--seconds wants a number above 0"))?;
        body.insert("seconds".into(), seconds.into());
    }
    let mut view = client.json("POST", DROPS_PATH, Some(&Value::Object(body)))?;
    while text(&view, "state") == "running" {
        let number = |field: &str| view.get(field).and_then(Value::as_f64).unwrap_or(0.0);
        let left = (number("seconds") - number("elapsed_seconds")).clamp(0.1, 60.0);
        std::thread::sleep(std::time::Duration::from_secs_f64(left));
        view = client.json("GET", DROPS_PATH, None)?;
    }
    if args.switch("json") {
        print_json(out, &view)?;
    }
    if let Some(err) = view.get("error").and_then(Value::as_str) {
        bail!("{err}");
    }
    if args.switch("json") {
        return Ok(());
    }
    let entries = view.get("entries").and_then(Value::as_array).cloned().unwrap_or_default();
    if entries.is_empty() {
        writeln!(out, "no packets dropped in {} s", text(&view, "elapsed_seconds"))?;
    } else {
        let rows: Vec<Vec<String>> = entries.iter().map(drop_row).collect();
        print_table(out, &["PACKETS", "REASON", "FUNCTION", "INTERFACE", "PROTOCOL", "FIRST PACKET"], &rows)?;
    }
    for card in view.get("cards").and_then(Value::as_array).into_iter().flatten() {
        writeln!(out, "{}: the card counted {} missed, {} receive errors, {} send errors", text(card, "interface"), text(card, "rx_missed"), text(card, "rx_errors"), text(card, "tx_errors"))?;
    }
    for (field, what) in [
        ("entries_left_out", "more lines not shown"),
        ("not_recorded", "packets not listed: too many different ones"),
        ("other_namespaces", "packets dropped in other network namespaces (containers)"),
    ] {
        if let Some(count) = view.get(field).and_then(Value::as_u64).filter(|count| *count > 0) {
            writeln!(out, "{count} {what}")?;
        }
    }
    Ok(())
}

/// One line of the drops table.
fn drop_row(entry: &Value) -> Vec<String> {
    let reason = match (text(entry, "reason"), text(entry, "reason_code")) {
        (name, code) if name.is_empty() && !code.is_empty() => format!("#{code}"),
        (name, _) => name,
    };
    let interface = match (text(entry, "interface"), entry.get("ifindex").and_then(Value::as_u64)) {
        (name, Some(index)) if name.is_empty() && index != 0 => format!("#{index}"),
        (name, _) => name,
    };
    let protocol = [text(entry, "protocol"), text(entry, "transport")].iter().filter(|part| !part.is_empty()).cloned().collect::<Vec<_>>().join(" ");
    let first = entry.get("example").cloned().unwrap_or_default();
    let end = |address: &str, port: &str| match (text(&first, address), text(&first, port)) {
        (address, port) if port.is_empty() => address,
        (address, port) if address.contains(':') => format!("[{address}]:{port}"),
        (address, port) => format!("{address}:{port}"),
    };
    let (source, destination) = (end("source", "source_port"), end("destination", "destination_port"));
    let first = if source.is_empty() { String::new() } else { format!("{source} > {destination}") };
    vec![text(entry, "packets"), or_dash(reason), or_dash(text(entry, "function")), or_dash(interface), or_dash(protocol), or_dash(first)]
}

fn run_flows(args: &CliArgs, client: &Client, out: &mut dyn Write) -> Result<()> {
    args.only(&["client-ip", "client-mac", "rule-id", "egress-id", "in-interface", "in-ifindex"])?;
    match args.positional.first().map(String::as_str) {
        Some("evict") => {}
        Some(other) => bail!("unknown flows command {}", quote(other)),
        None => bail!("usage: veer flows evict [--client-ip CIDR] [--client-mac MAC] [--rule-id N] [--egress-id N] [--in-interface NAME] [--in-ifindex N]"),
    }
    args.no_more_args(1)?;
    let mut body = Map::new();
    for (flag, field, number) in [
        ("client-ip", "client_ip", false),
        ("client-mac", "client_mac", false),
        ("rule-id", "rule_id", true),
        ("egress-id", "egress_id", true),
        ("in-interface", "in_interface", false),
        ("in-ifindex", "in_ifindex", true),
    ] {
        if let Some(value) = args.value(flag) {
            let value = if number { Value::from(value.parse::<u64>().map_err(|_| anyhow!("--{flag} wants a number"))?) } else { Value::String(value.to_string()) };
            body.insert(field.to_string(), value);
        }
    }
    if body.is_empty() {
        bail!("say which flows to evict: --client-ip, --client-mac, --rule-id, --egress-id, --in-interface or --in-ifindex");
    }
    let answer = client.json("POST", "/api/dataplane/flows/evict", Some(&Value::Object(body)))?;
    if args.switch("json") {
        return print_json(out, &answer);
    }
    writeln!(out, "evicted {} flows", answer.get("flows").and_then(Value::as_u64).unwrap_or(0))?;
    Ok(())
}

/// `veer plugin list|show|enable|disable|action|logs|records|record-set|
/// record-delete` (the other `veer plugin` commands work on packages and
/// do not need the daemon).
pub const PLUGIN_API_COMMANDS: &[&str] = &["list", "show", "enable", "disable", "action", "logs", "records", "record-set", "record-delete"];

fn run_plugin(sub: &str, args: &CliArgs, client: &Client, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    match sub {
        "list" => {
            args.only(&[])?;
            args.no_more_args(0)?;
            let value = client.json("GET", "/api/plugins", None)?;
            if args.switch("json") {
                return print_json(out, &value);
            }
            let rows: Vec<Vec<String>> = records(value)
                .iter()
                .map(|p| {
                    let enabled = match p.get("enabled").and_then(Value::as_bool) {
                        Some(false) => "off",
                        _ => "on",
                    };
                    vec![text(p, "id"), text(p, "version"), enabled.to_string(), or_dash(text(p, "status")), text(p, "name"), text(p, "error")]
                })
                .collect();
            print_table(out, &["ID", "VERSION", "ON", "STATUS", "NAME", "ERROR"], &rows)
        }
        "show" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            let id = path_segment(args.arg(0, "the plugin id")?, "plugin id")?;
            print_json(out, &client.json("GET", &format!("/api/plugins/{id}/state"), None)?)
        }
        "enable" | "disable" => {
            args.only(&[])?;
            args.no_more_args(1)?;
            let id = path_segment(args.arg(0, "the plugin id")?, "plugin id")?;
            let answer = client.json("POST", &format!("/api/plugins/{id}/state"), Some(&json!({"enabled": sub == "enable"})))?;
            report_change(out, args, &answer, &format!("{}d plugin {id}", sub))
        }
        "action" => {
            args.only(&["data", "file"])?;
            args.no_more_args(2)?;
            let id = path_segment(args.arg(0, "the plugin id")?, "plugin id")?;
            let action = path_segment(args.arg(1, "the action id")?, "action id")?;
            let payload = input_json(args, stdin)?.unwrap_or_else(|| json!({}));
            let answer = client.json("POST", &format!("/api/plugins/{id}/actions/{action}"), Some(&json!({"payload": payload})))?;
            match answer.get("result") {
                Some(result) if !result.is_null() && !args.switch("json") => print_json(out, result),
                _ => print_json(out, &answer),
            }
        }
        "logs" => {
            args.only(&["level", "limit", "before-id"])?;
            args.no_more_args(1)?;
            let id = path_segment(args.arg(0, "the plugin id")?, "plugin id")?;
            let mut query = Vec::new();
            for (flag, name) in [("level", "level"), ("limit", "limit"), ("before-id", "before_id")] {
                if let Some(value) = args.value(flag) {
                    query.push(format!("{name}={}", query_escape(value)));
                }
            }
            let path = if query.is_empty() { format!("/api/plugins/{id}/logs") } else { format!("/api/plugins/{id}/logs?{}", query.join("&")) };
            let value = client.json("GET", &path, None)?;
            if args.switch("json") {
                return print_json(out, &value);
            }
            // Oldest first, like a log file.
            let mut logs = records(value);
            logs.reverse();
            for entry in logs {
                let fields = match entry.get("fields") {
                    Some(Value::Object(map)) if !map.is_empty() => format!(" {}", Value::Object(map.clone())),
                    _ => String::new(),
                };
                writeln!(out, "{} {:5} {}{fields}", text(&entry, "created_at"), text(&entry, "level"), text(&entry, "message"))?;
            }
            Ok(())
        }
        "records" => {
            args.only(&["limit", "offset"])?;
            args.no_more_args(3)?;
            let id = path_segment(args.arg(0, "the plugin id")?, "plugin id")?;
            let resource = path_segment(args.arg(1, "the resource id")?, "resource id")?;
            let path = match args.positional.get(2) {
                Some(key) => format!("/api/plugins/{id}/resources/{resource}/{}", path_segment(key, "record key")?),
                None => {
                    let mut query = Vec::new();
                    for name in ["limit", "offset"] {
                        if let Some(value) = args.value(name) {
                            query.push(format!("{name}={}", query_escape(value)));
                        }
                    }
                    if query.is_empty() {
                        format!("/api/plugins/{id}/resources/{resource}")
                    } else {
                        format!("/api/plugins/{id}/resources/{resource}?{}", query.join("&"))
                    }
                }
            };
            print_json(out, &client.json("GET", &path, None)?)
        }
        "record-set" => {
            args.only(&["data", "file", "disabled"])?;
            args.no_more_args(3)?;
            let id = path_segment(args.arg(0, "the plugin id")?, "plugin id")?;
            let resource = path_segment(args.arg(1, "the resource id")?, "resource id")?;
            let key_text = args.arg(2, "the record key")?;
            let key = path_segment(key_text, "record key")?;
            let Some(data) = input_json(args, stdin)? else { bail!("record-set reads the record data from --data or --file") };
            let mut body = json!({"data": data});
            if args.switch("disabled") {
                body["enabled"] = Value::Bool(false);
            }
            let path = format!("/api/plugins/{id}/resources/{resource}/{key}");
            let response = client.call("PUT", &path, Some(&body))?;
            let answer = if response.status == 404 {
                body["key"] = Value::String(key_text.to_string());
                client.json("POST", &format!("/api/plugins/{id}/resources/{resource}"), Some(&body))?
            } else if response.status >= 400 {
                return Err(api_error("PUT", &path, &response));
            } else {
                serde_json::from_slice(&response.body).unwrap_or(Value::Null)
            };
            report_change(out, args, &answer, &format!("saved {resource}/{key_text} of plugin {id}"))
        }
        "record-delete" => {
            args.only(&[])?;
            args.no_more_args(3)?;
            let id = path_segment(args.arg(0, "the plugin id")?, "plugin id")?;
            let resource = path_segment(args.arg(1, "the resource id")?, "resource id")?;
            let key_text = args.arg(2, "the record key")?;
            let key = path_segment(key_text, "record key")?;
            let answer = client.json("DELETE", &format!("/api/plugins/{id}/resources/{resource}/{key}"), None)?;
            report_change(out, args, &answer, &format!("deleted {resource}/{key_text} of plugin {id}"))
        }
        other => bail!("unknown plugin command {}", quote(other)),
    }
}

// ---- veer readonly ----

/// Parses `90s`, `30m`, `2h`, `1d`, `1h30m`.
pub fn parse_cli_duration(value: &str) -> Result<i64> {
    let mut total: i64 = 0;
    let mut number = String::new();
    let mut any = false;
    for c in value.trim().chars() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let unit = match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            _ => bail!("invalid duration {} (use s, m, h or d, as in 30m)", quote(value)),
        };
        let n: i64 = number.parse().map_err(|_| anyhow!("invalid duration {}", quote(value)))?;
        total = total.saturating_add(n.saturating_mul(unit));
        number.clear();
        any = true;
    }
    if !number.is_empty() || !any || total <= 0 {
        bail!("invalid duration {} (use s, m, h or d, as in 30m)", quote(value));
    }
    Ok(total)
}

fn read_only_file_path(args: &CliArgs) -> Result<String> {
    let (_, dir) = crate::kernel_module_cli::kernel_helper_cli_install_dir(args.value("install-dir").unwrap_or(""))?;
    Ok(veer_gocompat::filepath::join(&[&dir, READ_ONLY_FILE_NAME]))
}

fn require_root() -> Result<()> {
    #[cfg(target_os = "linux")]
    if !rustix::process::geteuid().is_root() {
        bail!("veer readonly on and off need root");
    }
    Ok(())
}

/// `veer readonly status|on|off`: `path` is the state file, `now` Unix
/// seconds, `daemon` the socket (None: do not ask the daemon).
pub fn run_readonly(args: &CliArgs, path: &str, now: i64, daemon: Option<&dyn ApiTransport>, out: &mut dyn Write) -> Result<()> {
    args.only(&["for"])?;
    let sub = args.positional.first().map(String::as_str).unwrap_or("status");
    args.no_more_args(1)?;
    if sub != "off" && args.value("for").is_some() {
        bail!("--for goes with veer readonly off");
    }
    let changed = |record: ReadOnlyRecord| ReadOnlyRecord { changed_at: now, changed_by: read_only_changed_by(), ..record };
    match sub {
        "status" => {
            let read = read_read_only_file(path);
            let status = ReadOnlyStatus { active: false, record: None, error: String::new() };
            let status = match &read {
                Ok(None) => status,
                Ok(Some(record)) => ReadOnlyStatus { active: record_active(record, now), record: Some(record.clone()), ..status },
                Err(err) => ReadOnlyStatus { active: true, error: err.clone(), ..status },
            };
            let seen = daemon.map(|t| Client { transport: t }.call("GET", crate::web_auth_api::WEB_AUTH_SESSION_PATH, None));
            if args.switch("json") {
                let mut value = json!({"active": status.active, "state": status.describe(), "file": path});
                if let Some(record) = &status.record {
                    value["record"] = serde_json::from_slice(&veer_gocompat::json::marshal(record)?)?;
                }
                if let Some(Ok(response)) = &seen {
                    value["daemon"] = Value::from(response.header(READ_ONLY_HEADER) == Some("1"));
                }
                return print_json(out, &value);
            }
            writeln!(out, "read-only mode: {}", status.describe())?;
            if let Some(record) = &status.record {
                if record.changed_at > 0 {
                    let by = if record.changed_by.is_empty() { String::new() } else { format!(" by {}", record.changed_by) };
                    writeln!(out, "changed {}{by}", unix_time_text(record.changed_at))?;
                }
            }
            match seen {
                None => {}
                Some(Ok(response)) => match response.header(READ_ONLY_HEADER) {
                    Some(flag) => {
                        let daemon_active = flag == "1";
                        if daemon_active != status.active {
                            writeln!(out, "the daemon still has it {}; it rereads the file within a second", if daemon_active { "on" } else { "off" })?;
                        }
                    }
                    None => writeln!(out, "the running daemon does not know read-only mode (an older version)")?,
                },
                Some(Err(err)) => writeln!(out, "daemon: {err:#}")?,
            }
            Ok(())
        }
        "on" => {
            require_root()?;
            write_read_only_file(path, &changed(ReadOnlyRecord { enabled: true, ..Default::default() }))?;
            writeln!(out, "read-only mode on: the panel and the API over the network cannot change anything (veer commands on this host still can)")?;
            Ok(())
        }
        "off" => {
            require_root()?;
            match args.value("for") {
                None => {
                    write_read_only_file(path, &changed(ReadOnlyRecord { enabled: false, ..Default::default() }))?;
                    writeln!(out, "read-only mode off: the panel and the API can change things again")?;
                }
                Some(duration) => {
                    let secs = parse_cli_duration(duration)?;
                    if secs > READ_ONLY_MAX_PAUSE_SECS {
                        bail!("--for is at most 7d");
                    }
                    let until = now + secs;
                    write_read_only_file(path, &changed(ReadOnlyRecord { enabled: true, paused_until: until, ..Default::default() }))?;
                    writeln!(out, "read-only mode paused: changes are allowed until {}, then it is on again", unix_time_text(until))?;
                }
            }
            Ok(())
        }
        other => bail!("unknown readonly command {} (status, on or off)", quote(other)),
    }
}

// ---- entry points ----

/// The commands with an injected transport and input (tests).
pub fn run_api_command_with(command: &str, args: &CliArgs, transport: &dyn ApiTransport, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    let client = Client { transport };
    match command {
        "api" => run_raw_api(args, &client, stdin, out),
        "show" => run_show(args, &client, out),
        "flows" => run_flows(args, &client, out),
        "drops" => run_drops(args, &client, out),
        noun => match kind(noun) {
            Some(kind) => run_kind(kind, args, &client, stdin, out),
            None => bail!("unknown command {}", quote(noun)),
        },
    }
}

/// `veer plugin <PLUGIN_API_COMMANDS or PLUGIN_INSTALL_COMMANDS>` with an
/// injected transport (tests).
pub fn run_plugin_api_command_with(sub: &str, args: &CliArgs, transport: &dyn ApiTransport, stdin: &mut dyn Read, out: &mut dyn Write) -> Result<()> {
    if PLUGIN_INSTALL_COMMANDS.contains(&sub) {
        return plugin_install::run_plugin_install(sub, args, &Client { transport }, stdin, out);
    }
    run_plugin(sub, args, &Client { transport }, stdin, out)
}

/// (handled, error). Handles [`API_CLI_COMMANDS`].
pub fn run_api_cli(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> (bool, Result<()>) {
    let Some(command) = args.first().map(String::as_str).filter(|c| API_CLI_COMMANDS.contains(c)) else { return (false, Ok(())) };
    let rest = &args[1..];
    if matches!(rest.first().map(String::as_str), Some("help" | "-h" | "--help")) {
        write_api_cli_usage(command, stdout);
        return (true, Ok(()));
    }
    let parsed = match CliArgs::parse(rest) {
        Ok(parsed) => parsed,
        Err(err) => {
            write_api_cli_usage(command, stderr);
            return (true, Err(err));
        }
    };
    if parsed.switch("help") {
        write_api_cli_usage(command, stdout);
        return (true, Ok(()));
    }
    let result = (|| -> Result<()> {
        if command == "readonly" {
            let path = read_only_file_path(&parsed)?;
            let transport = socket_transport(&parsed)?;
            let daemon: Option<&dyn ApiTransport> = if parsed.positional.first().is_none_or(|s| s == "status") { Some(&transport) } else { None };
            return run_readonly(&parsed, &path, veer_gocompat::time::GoTime::now().unix_sec(), daemon, stdout);
        }
        let transport = socket_transport(&parsed)?;
        run_api_command_with(command, &parsed, &transport, &mut std::io::stdin(), stdout)
    })();
    (true, result)
}

/// `veer plugin <sub>` for [`PLUGIN_API_COMMANDS`] and
/// [`PLUGIN_INSTALL_COMMANDS`].
pub fn run_plugin_api_cli(sub: &str, rest: &[String], stdout: &mut dyn Write) -> Result<()> {
    if rest.first().map(String::as_str) == Some("help") {
        return write_plugin_command_usage(sub, stdout);
    }
    let parsed = CliArgs::parse(rest)?;
    if parsed.switch("help") {
        return write_plugin_command_usage(sub, stdout);
    }
    let transport = socket_transport(&parsed)?;
    run_plugin_api_command_with(sub, &parsed, &transport, &mut std::io::stdin(), stdout)
}

/// The usage of one `veer plugin` command: its lines of the full usage.
fn write_plugin_command_usage(sub: &str, w: &mut dyn Write) -> Result<()> {
    writeln!(w, "Usage:")?;
    let mut shown = false;
    for line in PLUGIN_API_USAGE.lines().chain(PLUGIN_INSTALL_USAGE.lines()) {
        // Lines that go on with a command are indented further.
        if let Some(command) = line.strip_prefix("  veer plugin ") {
            shown = command.split(' ').next().unwrap_or_default().split('|').any(|name| name == sub);
        }
        if shown {
            writeln!(w, "{line}")?;
        }
    }
    w.write_all(CONNECTION_USAGE.as_bytes())?;
    Ok(())
}

pub fn write_api_cli_usage(command: &str, w: &mut dyn Write) {
    let text = match command {
        "readonly" => READONLY_USAGE.to_string(),
        "api" => API_USAGE.to_string(),
        "show" => SHOW_USAGE.to_string(),
        "flows" => FLOWS_USAGE.to_string(),
        "drops" => DROPS_USAGE.to_string(),
        noun => kind_usage(noun),
    };
    let _ = w.write_all(text.as_bytes());
    let _ = w.write_all(CONNECTION_USAGE.as_bytes());
}

const CONNECTION_USAGE: &str = "
These commands talk to the running daemon through its local API socket
(api.sock in the install directory) and must run as root on the host.
  --install-dir DIR   Veer install directory (default: directory of this binary)
  --socket PATH       the socket, if not in the install directory
  --json              print the daemon's JSON answer
";

const READONLY_USAGE: &str = "Usage:
  veer readonly [status]
  veer readonly on
  veer readonly off [--for DURATION]

Read-only mode keeps the panel and the API over the network from changing
anything: they keep every read, and every write answers 423. veer commands
on this host are not affected, and neither is what the daemon and its
plugins do by themselves. The state is read-only.json in the install
directory; the daemon picks up a change within a second and keeps it
across restarts.
off --for 30m allows changes for a while (s, m, h or d; at most 7d), then
read-only mode is on again by itself.
";

const API_USAGE: &str = "Usage:
  veer api [METHOD] PATH [--data JSON | --data @FILE | --data - | --file FILE]

Calls any route of the panel's API (docs/API.md) as root on this host and
prints the JSON answer. METHOD defaults to GET.
Examples:
  veer api /api/rules
  veer api POST /api/rules/toggle?id=3
  veer api PUT /api/plugins/dns_core/resources/settings/default --file settings.json
";

const SHOW_USAGE: &str = "Usage:
  veer show interfaces | host-network | tags | workers | runtime | kernel-memory
  veer show egress-targets | devices | conns | plugin-sdk-contract
  veer show latency | accounting [--groups 1,2]
  veer show stats rules | sites | ranges | egress-nats

Prints what the panel shows, as JSON.
";

const FLOWS_USAGE: &str = "Usage:
  veer flows evict [--client-ip CIDR] [--client-mac MAC] [--rule-id N]
                   [--egress-id N] [--in-interface NAME] [--in-ifindex N]

Ends the active flows that match every given selector; their next packet
is classified again.
";

const DROPS_USAGE: &str = "Usage:
  veer drops [--seconds N]

Watches the packets the kernel drops for N seconds (10; 60 at most) and
lists them by reason, kernel function, interface and protocol, with the
first packet of each. The kernel gives reasons from Linux 5.17 on.
";

fn kind_usage(noun: &str) -> String {
    let Some(kind) = kind(noun) else { return String::new() };
    let mut text = format!(
        "Usage:
  veer {noun} [list]
  veer {noun} show ID
  veer {noun} add [--set FIELD=VALUE ...] [--file FILE | --data JSON]
  veer {noun} update ID [--set FIELD=VALUE ...] [--file FILE | --data JSON]
  veer {noun} delete ID
"
    );
    if kind.fields.contains(&"enabled") {
        text.push_str(&format!("  veer {noun} enable ID\n  veer {noun} disable ID\n"));
    }
    if kind.toggle {
        text.push_str(&format!("  veer {noun} toggle ID\n"));
    }
    match noun {
        "rule" => text.push_str("  veer rule validate [--set FIELD=VALUE ...] [--file FILE]   (fails when it is not valid)\n  veer rule batch --file FILE\n"),
        "network" => text.push_str("  veer network status\n  veer network reload\n  veer network repair\n  veer network persist-bridge ID\n"),
        "reservation" => text.push_str("  veer reservation candidates\n"),
        _ => {}
    }
    let example: String = kind.example.iter().map(|set| format!(" --set {set}")).collect();
    text.push_str(&format!(
        "\nExample:\n  veer {noun} add{example}\n\nFields: {}.\nupdate changes only the fields given. A --set value is text for text\nfields and JSON (true, false, a number) for the others.\n",
        kind.fields[1..].join(", ")
    ));
    text
}

/// The `veer plugin` usage lines of these commands.
pub const PLUGIN_API_USAGE: &str = "  veer plugin list                         installed plugins and their status
  veer plugin show ID                      a plugin's state
  veer plugin enable|disable ID            turn a plugin on or off
  veer plugin action ID ACTION [--data JSON|--file FILE]
                                           run a plugin action
  veer plugin logs ID [--level L] [--limit N] [--before-id N]
  veer plugin records ID RESOURCE [KEY]    a plugin's records
  veer plugin record-set ID RESOURCE KEY (--data JSON|--file FILE) [--disabled]
  veer plugin record-delete ID RESOURCE KEY
";

mod plugin_install;
mod token_keys;
pub use token_keys::{run_token_key_cli, run_token_key_command_with, TOKEN_KEY_COMMANDS};
pub use plugin_install::{PLUGIN_INSTALL_COMMANDS, PLUGIN_INSTALL_USAGE};

#[cfg(test)]
mod tests;
