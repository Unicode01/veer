//! Configuration parsing, boundary validation, domain splitting and
//! credential redaction for DDNS profiles.

use std::collections::BTreeMap;

use veer_plugin::js::{self, get as g};
use veer_plugin::netconf::iface_name;
use veer_plugin::{bail, json, Result, Value};

use crate::crypto::{base64_encode, hex_encode, percent_encode, sha256};

pub const MAX_PROFILES: usize = 32;
pub const MIN_TTL: u32 = 60;
pub const MAX_TTL: u32 = 86_400;
pub const DEFAULT_TTL: u32 = 300;
/// The free plans of Aliyun and DNSPod take no shorter one.
pub const DEFAULT_TTL_ALIYUN_DNSPOD: u32 = 600;
pub const MIN_INTERVAL_SECONDS: u64 = 60;
pub const MAX_INTERVAL_SECONDS: u64 = 86_400;
pub const DEFAULT_INTERVAL_SECONDS: u64 = 300;
pub const MAX_URL_LEN: usize = 512;
pub const MAX_BODY_LEN: usize = 4096;
pub const MAX_HEADERS: usize = 16;
/// DNSPod's line for everyone without a line of their own.
pub const DEFAULT_LINE: &str = "默认";

/// The name of a DNSPod line. Without one it is the default line, which the
/// international site calls `Default`.
pub fn dnspod_line(raw: &str) -> &str {
    if raw.is_empty() || raw.eq_ignore_ascii_case("default") { DEFAULT_LINE } else { raw }
}

/// The host's limit for the key of a KV entry or a secret.
const MAX_STORE_KEY_LEN: usize = 64;

/// Registry suffixes of two labels: a name of three labels that ends in one is
/// a domain of its own, not a host in the suffix. A rule for every short
/// ending would break hosts in real zones such as `nas.ab.de`.
const TWO_LABEL_SUFFIXES: &[&str] = &[
    "ac.cn", "com.cn", "edu.cn", "gov.cn", "net.cn", "org.cn",
    "com.hk", "edu.hk", "idv.hk", "net.hk", "org.hk", "com.mo", "net.mo", "org.mo",
    "com.tw", "edu.tw", "idv.tw", "net.tw", "org.tw",
    "ac.jp", "co.jp", "ne.jp", "or.jp", "ac.kr", "co.kr", "ne.kr", "or.kr",
    "com.sg", "edu.sg", "net.sg", "org.sg", "com.my", "net.my", "org.my",
    "co.id", "my.id", "or.id", "web.id", "ac.th", "co.th", "in.th", "or.th",
    "com.ph", "net.ph", "org.ph", "com.vn", "net.vn", "org.vn",
    "ac.in", "co.in", "net.in", "org.in", "co.il", "org.il",
    "com.au", "edu.au", "id.au", "net.au", "org.au", "ac.nz", "co.nz", "net.nz", "org.nz",
    "ac.uk", "co.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk",
    "com.pl", "net.pl", "org.pl", "com.tr", "net.tr", "org.tr", "com.ua", "net.ua", "org.ua",
    "com.ar", "net.ar", "org.ar", "com.br", "net.br", "org.br", "com.mx", "net.mx", "org.mx",
    "co.za", "net.za", "org.za", "eu.org",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Provider {
    Cloudflare,
    Aliyun,
    Dnspod,
    Huaweicloud,
    Webhook,
}

impl Provider {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cloudflare" => Ok(Provider::Cloudflare),
            "aliyun" => Ok(Provider::Aliyun),
            "dnspod" => Ok(Provider::Dnspod),
            "huaweicloud" => Ok(Provider::Huaweicloud),
            "webhook" => Ok(Provider::Webhook),
            other => bail!("unsupported provider '{other}' (expected cloudflare, aliyun, dnspod, huaweicloud, or webhook)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Cloudflare => "cloudflare",
            Provider::Aliyun => "aliyun",
            Provider::Dnspod => "dnspod",
            Provider::Huaweicloud => "huaweicloud",
            Provider::Webhook => "webhook",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceMode {
    Wan,
    Interface,
    Http,
}

impl SourceMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "wan" => Ok(SourceMode::Wan),
            "interface" => Ok(SourceMode::Interface),
            "http" => Ok(SourceMode::Http),
            other => bail!("unsupported source_mode '{other}' (expected wan, interface, or http)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SourceMode::Wan => "wan",
            SourceMode::Interface => "interface",
            SourceMode::Http => "http",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpVersion {
    Ipv4,
    Ipv6,
    Both,
}

impl IpVersion {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "ipv4" => Ok(IpVersion::Ipv4),
            "ipv6" => Ok(IpVersion::Ipv6),
            "both" => Ok(IpVersion::Both),
            other => bail!("unsupported ip_version '{other}' (expected ipv4, ipv6, or both)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            IpVersion::Ipv4 => "ipv4",
            IpVersion::Ipv6 => "ipv6",
            IpVersion::Both => "both",
        }
    }

    pub fn wants_v4(self) -> bool {
        matches!(self, IpVersion::Ipv4 | IpVersion::Both)
    }

    pub fn wants_v6(self) -> bool {
        matches!(self, IpVersion::Ipv6 | IpVersion::Both)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub key: String,
    pub name: String,
    pub enabled: bool,
    pub provider: Provider,
    /// Root / zone domain (e.g. `example.com`) or full domain when `record` is empty.
    pub domain: String,
    /// Subdomain / RR label (e.g. `home`, `@`, `*`, or empty for root / auto-split).
    pub record: String,
    pub source_mode: SourceMode,
    pub wan_id: String,
    pub interface: String,
    pub ip_version: IpVersion,
    pub allow_private: bool,
    pub ttl: u32,
    pub proxied: bool,
    pub interval_seconds: u64,
    pub ip_check_url_v4: String,
    pub ip_check_url_v6: String,
    pub zone_id: String,
    pub api_base: String,
    pub line: String,
    pub webhook_url: String,
    pub webhook_method: String,
    pub webhook_body: String,
    pub webhook_content_type: String,
    pub webhook_headers: BTreeMap<String, String>,
    pub webhook_expect: String,
}

impl Profile {
    pub fn from_record(record: &Value) -> Result<Self> {
        let key = js::text(g(record, "key"));
        let record_enabled = !js::is_false(g(record, "enabled"));
        let data = g(record, "data");
        if !data.is_object() {
            bail!("profile {key}: record data must be an object");
        }
        let provider = Provider::parse(&js::text(g(data, "provider")))?;
        let enabled = record_enabled && js::bool_value(g(data, "enabled"), true);
        let name = {
            let raw = js::text(g(data, "name"));
            if raw.is_empty() { key.clone() } else { raw }
        };
        if name.chars().count() > 64 {
            bail!("profile {key}: name exceeds 64 characters");
        }

        let domain = normalize_domain(&js::text(g(data, "domain")), provider != Provider::Webhook)?;
        let record_label = normalize_record_label(&js::text(g(data, "record")))?;

        let source_mode = SourceMode::parse(&js::text(g(data, "source_mode")))?;
        let wan_id = {
            let raw = js::text(g(data, "wan_id"));
            if raw.is_empty() { "default".to_string() } else { js::token_str(&raw) }
        };
        let raw_iface = js::text(g(data, "interface"));
        let interface = if raw_iface.is_empty() {
            String::new()
        } else {
            iface_name(&raw_iface, "interface")?
        };
        if source_mode == SourceMode::Interface && interface.is_empty() {
            bail!("profile {key}: interface is required when source_mode is interface");
        }

        let ip_version = IpVersion::parse(&js::text(g(data, "ip_version")))?;
        let allow_private = js::bool_value(g(data, "allow_private"), false);

        let ttl = parse_ttl(g(data, "ttl"), provider)?;
        let proxied = js::bool_value(g(data, "proxied"), false);
        let interval_seconds = parse_interval(g(data, "interval_seconds"))?;

        let ip_check_url_v4 = normalize_optional_http_url(&js::text(g(data, "ip_check_url_v4")), "ip_check_url_v4")?;
        let ip_check_url_v6 = normalize_optional_http_url(&js::text(g(data, "ip_check_url_v6")), "ip_check_url_v6")?;
        let api_base = normalize_optional_http_url(&js::text(g(data, "api_base")), "api_base")?;
        let zone_id = js::text(g(data, "zone_id"));
        if zone_id.len() > 128 || zone_id.chars().any(|c| c.is_whitespace() || c == '/' || c == '?' || c == '#') {
            bail!("profile {key}: zone_id contains invalid characters");
        }
        let line = dnspod_line(&js::text(g(data, "line"))).to_string();
        if line.chars().count() > 64 {
            bail!("profile {key}: line exceeds 64 characters");
        }

        let webhook_url = normalize_optional_http_url_template(&js::text(g(data, "webhook_url")), "webhook_url")?;
        let webhook_method = normalize_http_method(&js::text(g(data, "webhook_method")))?;
        let webhook_body = match g(data, "webhook_body") {
            Value::String(s) => s.clone(),
            Value::Null => String::new(),
            _ => bail!("profile {key}: webhook_body must be a string"),
        };
        if webhook_body.chars().count() > MAX_BODY_LEN {
            bail!("profile {key}: webhook_body exceeds {MAX_BODY_LEN} characters");
        }
        let webhook_content_type = {
            let raw = js::text(g(data, "webhook_content_type"));
            if raw.is_empty() { "application/json".to_string() } else { raw }
        };
        if webhook_content_type.len() > 128 || webhook_content_type.chars().any(|c| c == '\r' || c == '\n') {
            bail!("profile {key}: webhook_content_type is invalid");
        }
        let webhook_headers = parse_headers(g(data, "webhook_headers"))?;
        let webhook_expect = js::text(g(data, "webhook_expect"));
        if webhook_expect.chars().count() > 256 {
            bail!("profile {key}: webhook_expect exceeds 256 characters");
        }

        Ok(Profile {
            key,
            name,
            enabled,
            provider,
            domain,
            record: record_label,
            source_mode,
            wan_id,
            interface,
            ip_version,
            allow_private,
            ttl,
            proxied,
            interval_seconds,
            ip_check_url_v4,
            ip_check_url_v6,
            zone_id,
            api_base,
            line,
            webhook_url,
            webhook_method,
            webhook_body,
            webhook_content_type,
            webhook_headers,
            webhook_expect,
        })
    }

    /// Returns `(zone_domain, sub_domain, fqdn)` suitable for DNS APIs.
    ///
    /// - If `record` is set (e.g. `record = "home"`, `domain = "example.com"`):
    ///   `("example.com", "home", "home.example.com")`.
    /// - If `record` is `"@"`:
    ///   `("example.com", "@", "example.com")`.
    /// - If `record` is empty and `domain` has >= 3 labels (e.g. `"home.example.com"`):
    ///   splits first label as RR -> `("example.com", "home", "home.example.com")`.
    /// - If `record` is empty and `domain` has 2 labels (e.g. `"example.com"`) or is
    ///   one label under a registry suffix of two (e.g. `"example.com.cn"`):
    ///   `("example.com", "@", "example.com")`.
    pub fn split_domain(&self) -> (String, String, String) {
        let domain = self.domain.trim_end_matches('.');
        if domain.is_empty() {
            return (String::new(), String::new(), String::new());
        }
        if !self.record.is_empty() {
            if self.record == "@" {
                return (domain.to_string(), "@".to_string(), domain.to_string());
            }
            return (domain.to_string(), self.record.clone(), format!("{}.{domain}", self.record));
        }
        match domain.split_once('.') {
            Some((rr, root)) if root.contains('.') && !TWO_LABEL_SUFFIXES.contains(&root) => (root.to_string(), rr.to_string(), domain.to_string()),
            _ => (domain.to_string(), "@".to_string(), domain.to_string()),
        }
    }

    pub fn fqdn(&self) -> String {
        self.split_domain().2
    }

    /// A digest of where an update goes, what it writes besides the address and
    /// which answer it needs. With another one, an address sent before says
    /// nothing. It is kept in the open, so of the credentials it only holds
    /// when they were saved.
    pub fn target(&self, creds: &Credentials) -> String {
        let mut target = json!([
            self.provider.as_str(),
            self.domain,
            self.record,
            self.zone_id,
            self.api_base,
            self.line,
            self.ttl,
            self.proxied,
            self.webhook_url,
            self.webhook_method,
            self.webhook_body,
            self.webhook_content_type,
            self.webhook_headers,
            creds.saved_at,
        ]);
        // Left out when empty, so that the digests stored without it hold.
        if let Some(parts) = target.as_array_mut().filter(|_| !self.webhook_expect.is_empty()) {
            parts.push(json!(self.webhook_expect));
        }
        hex_encode(&sha256(target.to_string().as_bytes())[..8])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Credentials {
    pub api_token: String,
    pub api_email: String,
    pub api_key: String,
    pub access_key_id: String,
    pub access_key_secret: String,
    pub secret_id: String,
    pub secret_key: String,
    pub login_token: String,
    pub huawei_access_key: String,
    pub huawei_secret_key: String,
    pub webhook_url: String,
    pub auth_header_name: String,
    pub auth_header_value: String,
    pub basic_user: String,
    pub basic_password: String,
    pub secret_token: String,
    /// When they were saved, in milliseconds.
    pub saved_at: u64,
}

impl Credentials {
    pub fn from_secret(value: Option<&Value>) -> Self {
        let Some(v) = value else {
            return Credentials::default();
        };
        if !v.is_object() {
            return Credentials::default();
        }
        Credentials {
            api_token: js::text(g(v, "api_token")),
            api_email: js::text(g(v, "api_email")),
            api_key: js::text(g(v, "api_key")),
            access_key_id: js::text(g(v, "access_key_id")),
            access_key_secret: js::text(g(v, "access_key_secret")),
            secret_id: js::text(g(v, "secret_id")),
            secret_key: js::text(g(v, "secret_key")),
            login_token: js::text(g(v, "login_token")),
            huawei_access_key: js::text(g(v, "huawei_access_key")),
            huawei_secret_key: js::text(g(v, "huawei_secret_key")),
            webhook_url: js::text(g(v, "webhook_url")),
            auth_header_name: js::text(g(v, "auth_header_name")),
            auth_header_value: js::text(g(v, "auth_header_value")),
            basic_user: js::text(g(v, "basic_user")),
            basic_password: js::text(g(v, "basic_password")),
            secret_token: js::text(g(v, "secret_token")),
            saved_at: g(v, "saved_at").as_u64().unwrap_or(0),
        }
    }

    pub fn is_configured_for(&self, provider: Provider, profile_webhook_url: &str) -> bool {
        match provider {
            Provider::Cloudflare => !self.api_token.is_empty() || (!self.api_email.is_empty() && !self.api_key.is_empty()),
            Provider::Aliyun => !self.access_key_id.is_empty() && !self.access_key_secret.is_empty(),
            Provider::Dnspod => (!self.secret_id.is_empty() && !self.secret_key.is_empty()) || !self.login_token.is_empty(),
            Provider::Huaweicloud => !self.huawei_access_key.is_empty() && !self.huawei_secret_key.is_empty(),
            Provider::Webhook => !self.webhook_url.is_empty() || !profile_webhook_url.is_empty(),
        }
    }

    pub fn validate_for_save(&self, provider: Provider) -> Result<()> {
        if !self.webhook_url.is_empty() {
            normalize_optional_http_url_template(&self.webhook_url, "webhook_url")?;
        }
        if !self.auth_header_name.is_empty() {
            validate_header_name(&self.auth_header_name)?;
        }
        if self.auth_header_value.chars().any(|c| c == '\r' || c == '\n') {
            bail!("auth_header_value contains invalid newline characters");
        }
        if !self.login_token.is_empty() && !self.login_token.contains(',') {
            bail!("dnspod login_token must be in '<id>,<token>' format");
        }
        match provider {
            Provider::Cloudflare => {
                if self.api_token.is_empty() && (self.api_email.is_empty() || self.api_key.is_empty()) {
                    bail!("cloudflare requires api_token, or both api_email and api_key");
                }
            }
            Provider::Aliyun => {
                if self.access_key_id.is_empty() || self.access_key_secret.is_empty() {
                    bail!("aliyun requires access_key_id and access_key_secret");
                }
            }
            Provider::Dnspod => {
                let has_tc3 = !self.secret_id.is_empty() && !self.secret_key.is_empty();
                let has_token = !self.login_token.is_empty();
                if !has_tc3 && !has_token {
                    bail!("dnspod requires secret_id + secret_key (Tencent Cloud API 3.0) or login_token");
                }
            }
            Provider::Huaweicloud => {
                if self.huawei_access_key.is_empty() || self.huawei_secret_key.is_empty() {
                    bail!("huaweicloud requires huawei_access_key and huawei_secret_key");
                }
            }
            Provider::Webhook => {
                // Webhook may have credentials in URL, headers, basic auth, or token, or none if profile URL is used.
                if !self.basic_password.is_empty() && self.basic_user.is_empty() {
                    bail!("basic_user is required when basic_password is set");
                }
            }
        }
        Ok(())
    }

    /// Replaces the secret values occurring in `text`, also in the form they
    /// have in a URL, with `[redacted]`.
    pub fn redact(&self, text: &str) -> String {
        // A service that repeats what it was sent may show a part of a value
        // (the token after "Bearer" or the ID), or what was made of two.
        let basic = base64_encode(format!("{}:{}", self.basic_user, self.basic_password).as_bytes());
        let mut out = text.to_string();
        for secret in [
            // First: another one can be a part of it.
            self.webhook_url.as_str(),
            &self.api_token,
            &self.api_key,
            &self.access_key_secret,
            &self.secret_key,
            &self.login_token,
            self.login_token.split_once(',').map_or("", |(_, token)| token.trim()),
            &self.huawei_secret_key,
            &self.auth_header_value,
            self.auth_header_value.split_whitespace().next_back().unwrap_or(""),
            if self.basic_password.is_empty() { "" } else { &basic },
            &self.basic_password,
            &self.secret_token,
        ] {
            if secret.len() >= 4 {
                out = out.replace(secret, "[redacted]").replace(&percent_encode(secret), "[redacted]");
            }
        }
        out
    }

    /// Returns a non-secret summary of which credential fields are present.
    pub fn summary(&self) -> Value {
        veer_plugin::json!({
            "has_api_token": !self.api_token.is_empty(),
            "has_api_key": !self.api_email.is_empty() && !self.api_key.is_empty(),
            "has_aliyun_key": !self.access_key_id.is_empty() && !self.access_key_secret.is_empty(),
            "has_tc3_key": !self.secret_id.is_empty() && !self.secret_key.is_empty(),
            "has_login_token": !self.login_token.is_empty(),
            "has_huawei_key": !self.huawei_access_key.is_empty() && !self.huawei_secret_key.is_empty(),
            "has_webhook_url": !self.webhook_url.is_empty(),
            "has_auth_header": !self.auth_header_name.is_empty() && !self.auth_header_value.is_empty(),
            "has_basic_auth": !self.basic_user.is_empty(),
            "has_secret_token": !self.secret_token.is_empty(),
        })
    }
}

/// The name of a profile's credentials in the secret store.
pub fn secret_key(profile_key: &str) -> String {
    store_key("cred_", profile_key)
}

/// The name of a profile's state in the KV store.
pub fn state_key(profile_key: &str) -> String {
    store_key("ddns_state_", profile_key)
}

/// A profile's key can be as long as the whole name may be: a digest stands for
/// one that does not fit behind the prefix.
fn store_key(prefix: &str, profile_key: &str) -> String {
    let name = format!("{prefix}{profile_key}");
    if name.len() <= MAX_STORE_KEY_LEN {
        return name;
    }
    format!("{prefix}{}", hex_encode(&sha256(profile_key.as_bytes())[..16]))
}

fn parse_ttl(raw: &Value, provider: Provider) -> Result<u32> {
    if raw.is_null() {
        return Ok(match provider {
            Provider::Cloudflare => 1,
            Provider::Aliyun | Provider::Dnspod => DEFAULT_TTL_ALIYUN_DNSPOD,
            Provider::Huaweicloud | Provider::Webhook => DEFAULT_TTL,
        });
    }
    let Some(n) = raw.as_i64() else {
        bail!("ttl must be an integer");
    };
    if provider == Provider::Cloudflare && n == 1 {
        return Ok(1);
    }
    if n < MIN_TTL as i64 || n > MAX_TTL as i64 {
        bail!("ttl must be between {MIN_TTL} and {MAX_TTL} seconds (or 1 for Cloudflare auto)");
    }
    Ok(n as u32)
}

fn parse_interval(raw: &Value) -> Result<u64> {
    if raw.is_null() {
        return Ok(DEFAULT_INTERVAL_SECONDS);
    }
    let Some(n) = raw.as_i64() else {
        bail!("interval_seconds must be an integer");
    };
    if n == 0 {
        return Ok(0);
    }
    if n < MIN_INTERVAL_SECONDS as i64 || n > MAX_INTERVAL_SECONDS as i64 {
        bail!("interval_seconds must be 0 (event-only) or between {MIN_INTERVAL_SECONDS} and {MAX_INTERVAL_SECONDS}");
    }
    Ok(n as u64)
}

pub fn normalize_domain(raw: &str, required: bool) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        if required {
            bail!("domain is required");
        }
        return Ok(String::new());
    }
    if trimmed.len() > 253 {
        bail!("domain exceeds 253 characters");
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        bail!("domain must include at least two labels (e.g. example.com)");
    }
    for label in labels {
        if !valid_dns_label(label) {
            bail!("domain contains invalid label '{label}'");
        }
    }
    Ok(trimmed)
}

pub fn normalize_record_label(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed == "@" || trimmed == "*" {
        return Ok(trimmed);
    }
    if trimmed.len() > 128 {
        bail!("record exceeds 128 characters");
    }
    for (idx, label) in trimmed.split('.').enumerate() {
        if idx == 0 && label == "*" {
            continue;
        }
        if !valid_dns_label(label) {
            bail!("record contains invalid label '{label}'");
        }
    }
    Ok(trimmed)
}

fn valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
}

pub fn normalize_optional_http_url(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > MAX_URL_LEN {
        bail!("{field} exceeds {MAX_URL_LEN} bytes");
    }
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        bail!("{field} must start with https:// or http://");
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        bail!("{field} contains invalid characters");
    }
    let rest = trimmed.strip_prefix("https://").or_else(|| trimmed.strip_prefix("http://")).unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("{field} must specify a valid host without embedded credentials");
    }
    Ok(trimmed.to_string())
}

pub fn normalize_optional_http_url_template(raw: &str, field: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > MAX_URL_LEN {
        bail!("{field} exceeds {MAX_URL_LEN} bytes");
    }
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://") {
        bail!("{field} must start with https:// or http://");
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace() || c == '\\') {
        bail!("{field} contains invalid characters");
    }
    let rest = trimmed.strip_prefix("https://").or_else(|| trimmed.strip_prefix("http://")).unwrap_or("");
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        bail!("{field} must include a host");
    }
    Ok(trimmed.to_string())
}

fn normalize_http_method(raw: &str) -> Result<String> {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "" | "POST" => Ok("POST".to_string()),
        "GET" | "PUT" | "PATCH" => Ok(upper),
        other => bail!("unsupported webhook_method '{other}' (expected GET, POST, PUT, or PATCH)"),
    }
}

fn validate_header_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        bail!("header name must be 1..64 characters");
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(lower.as_str(), "host" | "content-length" | "transfer-encoding" | "connection") {
        bail!("header '{trimmed}' is reserved by the HTTP client");
    }
    if !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        bail!("header name '{trimmed}' contains invalid characters");
    }
    Ok(())
}

fn parse_headers(raw: &Value) -> Result<BTreeMap<String, String>> {
    if raw.is_null() {
        return Ok(BTreeMap::new());
    }
    let Some(map) = raw.as_object() else {
        bail!("webhook_headers must be an object");
    };
    if map.len() > MAX_HEADERS {
        bail!("webhook_headers exceeds {MAX_HEADERS} entries");
    }
    let mut out = BTreeMap::new();
    for (k, v) in map {
        validate_header_name(k)?;
        let val = js::text(v);
        if val.len() > 512 || val.chars().any(|c| c == '\r' || c == '\n') {
            bail!("header '{k}' has an invalid value");
        }
        out.insert(k.trim().to_string(), val);
    }
    Ok(out)
}
