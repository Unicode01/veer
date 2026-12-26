//! Core management and core configuration: core-manager.js and
//! core-drivers.js. Core-specific configuration ends here; the WAN and the
//! packet handoff are shared by every driver.

use veer_plugin::js::{self, get as g, truthy};
use veer_plugin::{bail, json, Map, Result, Value};

use crate::{coreconf, fail};

pub fn driver(value: &Value) -> Result<String> {
    match value.as_str() {
        Some(name @ ("mihomo" | "sing_box" | "xray")) => Ok(name.to_string()),
        _ => bail!("Core management supports Mihomo, sing-box and xray"),
    }
}

fn release_version(version: &str) -> bool {
    // ^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-.][a-zA-Z0-9]+)*$
    let bytes = version.strip_prefix('v').unwrap_or(version).as_bytes();
    let mut i = 0;
    for part in 0..3 {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
        if part < 2 {
            if i >= bytes.len() || bytes[i] != b'.' {
                return false;
            }
            i += 1;
        }
    }
    while i < bytes.len() {
        if bytes[i] != b'-' && bytes[i] != b'.' {
            return false;
        }
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    true
}

/// The binary store request for an official core release.
pub fn install(payload: &Value, host: &Value) -> Result<Value> {
    let driver = driver(g(payload, "driver"))?;
    if js::string(g(host, "os")) != "linux" {
        bail!("VPN core installation requires Linux");
    }
    // Baseline amd64 and conservative ARM/MIPS builds avoid assuming CPU extensions.
    let arch = js::string(g(host, "arch"));
    if driver == "xray" {
        return xray_install(payload, host, &arch);
    }
    let mapped = if driver == "mihomo" {
        match arch.as_str() {
            "amd64" => "amd64-compatible",
            "arm64" => "arm64",
            "arm" => "armv5",
            "386" => "386",
            "mips" => "mips-softfloat",
            "mipsle" => "mipsle-softfloat",
            "mips64" => "mips64",
            "mips64le" => "mips64le",
            "riscv64" => "riscv64",
            "loong64" => "loong64-abi2",
            _ => "",
        }
    } else {
        match arch.as_str() {
            "amd64" => "amd64",
            "arm64" => "arm64",
            "arm" => "armv5",
            "386" => "386",
            "mips" => "mips-softfloat",
            "mipsle" => "mipsle-softfloat",
            "mips64" => "mips64-softfloat",
            "mips64le" => "mips64le-softfloat",
            "riscv64" => "riscv64",
            "loong64" => "loong64",
            _ => "",
        }
    };
    if mapped.is_empty() {
        bail!("No official core build for host architecture {arch}");
    }
    let release = release(payload)?;
    let mihomo = driver == "mihomo";
    let repo = if mihomo { "MetaCubeX/mihomo" } else { "SagerNet/sing-box" };
    let mut request = json!({
        "id": driver,
        "executable": if mihomo { "mihomo" } else { "sing-box" },
        "format": if mihomo { "gzip" } else { "tar.gz" },
        "release_url": format!("https://api.github.com/repos/{repo}/releases/{release}"),
        "asset": if mihomo { format!("mihomo-linux-{mapped}-{{tag}}.gz") } else { format!("sing-box-{{version}}-linux-{mapped}.tar.gz") },
        "check_args": if mihomo { json!(["-v"]) } else { json!(["version"]) },
    });
    if !mihomo {
        request["archive_path"] = json!(format!("sing-box-{{version}}-linux-{mapped}/sing-box"));
    }
    pin(payload, &mut request)?;
    Ok(request)
}

/// The process.binaryInstall request importing an uploaded core
/// (`cores/<name>`): an executable, or a gzip, tar.gz or zip archive with
/// the executable as `member` (by default the core's own name, found at any
/// depth).
pub fn import(driver: &str, name: &str, version: &str, member: &str, format: &str) -> Result<Value> {
    let executable = match driver {
        "mihomo" => "mihomo",
        "sing_box" => "sing-box",
        "xray" => "xray",
        _ => return Err(fail("core_driver_invalid", "Only Mihomo, sing-box and Xray cores can be imported")),
    };
    let valid_version = !version.is_empty()
        && version.len() <= 64
        && version.as_bytes()[0].is_ascii_alphanumeric()
        && version.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !version.contains("..");
    if !valid_version {
        return Err(fail("core_version_invalid", "Version must be 1-64 of A-Z a-z 0-9 . _ - starting with a letter or digit"));
    }
    let mut request = json!({
        "id": driver,
        "executable": executable,
        "version": version,
        "format": format,
        "file": format!("{}/{name}", crate::files::CORES),
        "check_args": if driver == "mihomo" { json!(["-v"]) } else { json!(["version"]) },
    });
    if format == "tar.gz" || format == "zip" {
        let member = if member.is_empty() { executable } else { member };
        let valid = member.len() <= 256
            && !member.starts_with('/')
            && !member.contains('\\')
            && member.split('/').all(|part| !part.is_empty() && part != "." && part != "..");
        if !valid {
            return Err(fail("core_member_invalid", "The executable inside the archive must be a relative path"));
        }
        request["archive_path"] = json!(member);
    }
    Ok(request)
}

/// The release path of the GitHub API: latest stable, or the tag asked for.
fn release(payload: &Value) -> Result<String> {
    let mut version = js::string(js::or(g(payload, "version"), &json!(""))).trim().to_string();
    if !version.is_empty() && !release_version(&version) {
        bail!("Use a release version such as v1.19.33, or leave blank for latest stable");
    }
    if !version.is_empty() && !version.starts_with('v') {
        version = format!("v{version}");
    }
    Ok(if version.is_empty() { "latest".to_string() } else { format!("tags/{version}") })
}

fn pin(payload: &Value, request: &mut Value) -> Result<()> {
    if truthy(g(payload, "sha256")) {
        let sum = js::string(g(payload, "sha256"));
        if sum.len() != 64 || !sum.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("SHA256 must contain 64 hexadecimal characters");
        }
        request["sha256"] = json!(sum.to_lowercase());
    }
    Ok(())
}

/// Xray ships zip archives; hosts without zip extraction cannot install it.
/// The 32-bit MIPS archives carry a soft-float build next to the default
/// one, the same choice as for the other cores.
fn xray_install(payload: &Value, host: &Value, arch: &str) -> Result<Value> {
    if !js::array(g(host, "available_features")).iter().any(|f| *f == json!("control.process_binaries.zip.v1")) {
        return Err(crate::fail("core_format_unsupported", "此 Veer 版本不能解压 Xray 的 zip 发布包，请先升级 Veer"));
    }
    let (asset, member) = match arch {
        "amd64" => ("64", "xray"),
        "386" => ("32", "xray"),
        "arm64" => ("arm64-v8a", "xray"),
        "arm" => ("arm32-v5", "xray"),
        "mips" => ("mips32", "xray_softfloat"),
        "mipsle" => ("mips32le", "xray_softfloat"),
        "mips64" => ("mips64", "xray"),
        "mips64le" => ("mips64le", "xray"),
        "riscv64" => ("riscv64", "xray"),
        "loong64" => ("loong64", "xray"),
        _ => bail!("No official core build for host architecture {arch}"),
    };
    let mut request = json!({
        "id": "xray",
        "executable": "xray",
        "format": "zip",
        "release_url": format!("https://api.github.com/repos/XTLS/Xray-core/releases/{}", release(payload)?),
        "asset": format!("Xray-linux-{asset}.zip"),
        "archive_path": member,
        "check_args": ["version"],
    });
    pin(payload, &mut request)?;
    Ok(request)
}

fn object<'a>(value: &'a mut Value, label: &str) -> Result<&'a mut Map<String, Value>> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(fail("core_config_invalid", &format!("{label} must be a JSON object"))),
    }
}

fn bind_source(config: &mut Value, p: &Value) -> Result<()> {
    let upstream_ip = js::string(js::or(g(p, "upstream_ip"), &json!("")));
    if upstream_ip.is_empty() {
        return Ok(());
    }
    let key = if upstream_ip.contains(':') { "inet6_bind_address" } else { "inet4_bind_address" };
    let bind = |value: &mut Map<String, Value>| {
        if truthy(value.get("detour").unwrap_or(&Value::Null)) {
            return; // The last outbound in the chain owns the socket.
        }
        // A source address disables sing-box's default_interface inheritance.
        // Bind both explicitly to retain the selected physical uplink.
        value.insert("bind_interface".into(), p["upstream_interface"].clone());
        value.insert(key.into(), json!(upstream_ip));
    };
    if let Some(outbounds) = config.get_mut("outbounds").and_then(Value::as_array_mut) {
        for value in outbounds.iter_mut() {
            let value = object(value, "Outbound")?;
            let ty = js::string(value.get("type").unwrap_or(&Value::Null));
            if !["selector", "urltest", "block", "dns"].contains(&ty.as_str()) {
                bind(value);
            }
        }
    }
    // Bootstrap DNS also creates physical sockets; DNS sent through a proxy
    // inherits that proxy's binding instead of binding the inner connection.
    if let Some(servers) = config.get_mut("dns").and_then(|dns| dns.get_mut("servers")).and_then(Value::as_array_mut) {
        for value in servers.iter_mut() {
            if let Value::Object(server) = value {
                let ty = js::string(server.get("type").unwrap_or(&Value::Null));
                if ["local", "udp", "tcp", "tls", "quic", "https", "h3", "dhcp", "mdns"].contains(&ty.as_str()) {
                    bind(server);
                }
            }
        }
    }
    Ok(())
}

/// The core executable: a locally installed mihomo, sing-box or xray binary.
pub fn command(driver: &str, path: &Value) -> Result<String> {
    let name = match driver {
        "mihomo" => "mihomo",
        "xray" => "xray",
        _ => "sing-box",
    };
    let path = if truthy(path) { js::string(path) } else { format!("/usr/local/bin/{name}") };
    let suffix_ok = path.ends_with(&format!("/{name}"));
    let chars_ok = path.starts_with('/') && path.len() > 1 && path.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'-'));
    // /(\.\.?)(\/|$)
    let dots = path.split('/').any(|part| part == "." || part == "..");
    if !suffix_ok || !chars_ok || dots {
        return Err(fail("core_path_invalid", &format!("Core executable must be a locally installed {name} binary")));
    }
    Ok(path)
}

/// The control API a core opens on loopback: port and secret.
pub type Controller<'a> = Option<(u16, &'a str)>;

/// The arguments that run a core with its configuration file (legacy pre-v30).
pub fn args(driver: &str) -> Value {
    args_for(driver, false)
}

/// Core arguments with optional SDK v30 persistent `{work_dir}` support for
/// Mihomo `rule-providers` and sing-box `rule_set` / `cache_file`.
pub fn args_for(driver: &str, work_dir: bool) -> Value {
    match driver {
        "mihomo" => {
            if work_dir {
                json!(["-d", "{work_dir}", "-f", "{config}"])
            } else {
                json!(["-d", ".", "-f", "{config}"])
            }
        }
        // Xray reads only a config file with a known extension: the host
        // names it config.json (control.process.config_json.v1).
        "xray" => json!(["run", "-format", "json", "-c", "{config.json}"]),
        _ => {
            if work_dir {
                json!(["run", "-c", "{config}", "-D", "{work_dir}"])
            } else {
                json!(["run", "-c", "{config}"])
            }
        }
    }
}

/// The process start spec for a core: {command, args, config}. An exit
/// gets Veer's TUN and the uplink binding; a service runs listeners only.
/// The control API, when given, replaces any the configuration had.
pub fn build(p: &Value, text: Option<&str>, controller: Controller) -> Result<Value> {
    let driver = js::string(g(p, "driver"));
    let core = command(&driver, g(p, "core_path"))?;
    let Some(text) = text.filter(|t| !t.trim().is_empty()) else {
        return Err(fail("core_config_invalid", "Save a core configuration first"));
    };
    let parsed = serde_json::from_str::<Value>(text).ok().filter(Value::is_object);
    let mut config = match parsed {
        Some(saved) if coreconf::is_managed(&saved) => {
            if !js::strict_eq(g(&saved, "driver"), g(p, "driver")) {
                return Err(fail("core_config_invalid", "Saved node configuration belongs to another core"));
            }
            coreconf::generate(&saved)?
        }
        Some(native) => native,
        None if driver == "mihomo" => {
            // A native Mihomo YAML document: rewrite only Veer's blocks.
            let (_, hijack) = coreconf::mihomo_yaml(text, &[], &Map::new())?;
            let mut set = coreconf::mihomo_owned(p, &hijack, controller);
            if let Some(listener) = coreconf::mihomo_tcp_listener(p) {
                // A list of the document's own cannot be added to as text.
                if coreconf::has_top_key(text, "listeners") {
                    return Err(fail("kernel_tcp_listeners", "The configuration has listeners of its own"));
                }
                set.insert("listeners".into(), json!([listener]));
            }
            if !text.lines().any(|l| l.starts_with("find-process-mode:")) {
                set.insert("find-process-mode".into(), json!("off"));
            }
            let (out, _) = coreconf::mihomo_yaml(text, coreconf::mihomo_removed(), &set)?;
            return Ok(json!({"command": core, "args": args(&driver), "config": out}));
        }
        None => return Err(fail("core_config_invalid", "Core configuration must be valid JSON")),
    };
    if text.len() > coreconf::CONFIG_MAX * 2 {
        return Err(fail("core_config_invalid", "Core configuration is too large"));
    }
    let service = js::string(g(p, "role")) == "service";
    match driver.as_str() {
        "mihomo" => {
            let hijack = {
                let tun = g(&config, "tun");
                js::or(if truthy(tun) { g(tun, "dns-hijack") } else { &Value::Null }, &json!([])).clone()
            };
            let map = object(&mut config, "Core configuration")?;
            for key in coreconf::mihomo_removed() {
                map.remove(*key);
            }
            if !map.contains_key("find-process-mode") {
                map.insert("find-process-mode".into(), json!("off"));
            }
            for (k, v) in coreconf::mihomo_owned(p, &hijack, controller) {
                map.insert(k, v);
            }
            if let Some(listener) = coreconf::mihomo_tcp_listener(p) {
                let mut listeners = vec![listener];
                listeners.extend(js::array(map.get("listeners").unwrap_or(&Value::Null)));
                map.insert("listeners".into(), json!(listeners));
            }
        }
        "xray" => xray(p, &mut config, controller)?,
        _ => sing_box(p, &mut config, controller, service)?,
    }
    Ok(json!({"command": core, "args": args(&driver), "config": config.to_string()}))
}

fn sing_box(p: &Value, config: &mut Value, controller: Controller, service: bool) -> Result<()> {
    let mut kept = Vec::new();
    for inbound in js::array(g(config, "inbounds")) {
        if !inbound.is_object() {
            return Err(fail("core_config_invalid", "Inbound must be a JSON object"));
        }
        if js::string(g(&inbound, "type")) == "tun" {
            if service {
                return Err(fail("core_config_invalid", "A service core cannot open a TUN; use an exit profile"));
            }
            continue; // Veer's TUN replaces it.
        }
        kept.push(inbound);
    }
    if !service {
        let slot = js::string(g(p, "slot"));
        let tun_address = format!("198.18.{slot}.1/30");
        let tun_address_v6 = format!("fdfe:dcba:9876:{slot}::1/126");
        kept.insert(0, json!({"type": "tun", "tag": "veer-vpn", "interface_name": p["interface"], "address": [tun_address, tun_address_v6],
            "mtu": p["mtu"], "stack": "gvisor", "auto_route": false, "auto_redirect": false}));
        if let Some(port) = g(p, "tcp_port").as_u64() {
            kept.insert(1, json!({"type": "tproxy", "tag": coreconf::TCP_INBOUND, "listen": "127.0.0.1", "listen_port": port, "network": "tcp"}));
        }
    }
    config["inbounds"] = Value::Array(kept);
    // An endpoint that is a system interface would add a second network
    // topology to the host behind Veer's back.
    for endpoint in js::array(g(config, "endpoints")) {
        if !endpoint.is_object() {
            return Err(fail("core_config_invalid", "Endpoint must be a JSON object"));
        }
        if js::is_true(g(&endpoint, "system")) {
            return Err(fail("core_config_invalid", "Endpoints must not create system interfaces (system: true)"));
        }
    }
    if g(config, "endpoints").as_array().map(Vec::is_empty).unwrap_or(false) {
        config.as_object_mut().unwrap().remove("endpoints");
    }
    if !service || truthy(g(p, "upstream_interface")) {
        if !truthy(g(config, "route")) {
            config["route"] = json!({});
        }
        let route = object(config.get_mut("route").unwrap(), "Route configuration")?;
        route.insert("auto_detect_interface".into(), json!(false));
        route.insert("default_interface".into(), p["upstream_interface"].clone());
    }
    bind_source(config, p)?;
    if truthy(g(config, "experimental")) {
        let experimental = object(config.get_mut("experimental").unwrap(), "Experimental configuration")?;
        experimental.remove("clash_api");
        if experimental.is_empty() {
            config.as_object_mut().unwrap().remove("experimental");
        }
    }
    if let Some((port, secret)) = controller {
        if !truthy(g(config, "experimental")) {
            config["experimental"] = json!({});
        }
        config["experimental"]["clash_api"] = json!({"external_controller": format!("127.0.0.1:{port}"), "secret": secret});
    }
    Ok(())
}

/// xray: Veer's TUN inbound for an exit, every outbound bound to the
/// uplink; the configuration's own TUN inbounds and gRPC API are dropped.
fn xray(p: &Value, config: &mut Value, _controller: Controller) -> Result<()> {
    let service = js::string(g(p, "role")) == "service";
    let mut kept = Vec::new();
    let mut sniffing = Value::Null;
    for inbound in js::array(g(config, "inbounds")) {
        if !inbound.is_object() {
            return Err(fail("core_config_invalid", "Inbound must be a JSON object"));
        }
        if js::string(g(&inbound, "protocol")) == "tun" {
            // A placeholder without settings only carries sniffing for Veer's TUN.
            let placeholder = js::string(g(&inbound, "tag")) == "veer-vpn" && g(&inbound, "settings").is_null();
            if service && !placeholder {
                return Err(fail("core_config_invalid", "A service core cannot open a TUN; use an exit profile"));
            }
            if sniffing.is_null() && g(&inbound, "sniffing").is_object() {
                sniffing = inbound["sniffing"].clone();
            }
            continue;
        }
        // The API inbound of a configuration's own "api" section ("tunnel"
        // is the newer name of dokodemo-door).
        if matches!(js::string(g(&inbound, "protocol")).as_str(), "dokodemo-door" | "tunnel") && js::string(g(g(config, "api"), "tag")) == js::string(g(&inbound, "tag")) && truthy(g(&inbound, "tag")) {
            continue;
        }
        kept.push(inbound);
    }
    if !service {
        let slot = js::string(g(p, "slot"));
        let gateway = format!("198.18.{slot}.1/30");
        let gateway_v6 = format!("fdfe:dcba:9876:{slot}::1/126");
        let mut tun = json!({"tag": "veer-vpn", "protocol": "tun", "settings": {"name": p["interface"], "mtu": p["mtu"],
            "gateway": [gateway, gateway_v6], "autoOutboundsInterface": p["upstream_interface"]}});
        if !sniffing.is_null() {
            tun["sniffing"] = sniffing;
        }
        kept.insert(0, tun);
    }
    config["inbounds"] = Value::Array(kept);
    if let Some(map) = config.as_object_mut() {
        map.remove("api");
    }
    if !service || truthy(g(p, "upstream_interface")) {
        let upstream = p["upstream_interface"].clone();
        if let Some(outbounds) = config.get_mut("outbounds").and_then(Value::as_array_mut) {
            for outbound in outbounds.iter_mut() {
                let o = object(outbound, "Outbound")?;
                let protocol = js::string(o.get("protocol").unwrap_or(&Value::Null));
                if matches!(protocol.as_str(), "blackhole" | "dns" | "loopback") {
                    continue;
                }
                let stream = o.entry("streamSettings").or_insert_with(|| json!({}));
                let stream = object(stream, "streamSettings")?;
                let sockopt = stream.entry("sockopt").or_insert_with(|| json!({}));
                let sockopt = object(sockopt, "sockopt")?;
                // A chained outbound dials through its front; the front owns the socket.
                if !sockopt.contains_key("dialerProxy") {
                    sockopt.insert("interface".into(), upstream.clone());
                }
            }
        }
    }
    Ok(())
}
