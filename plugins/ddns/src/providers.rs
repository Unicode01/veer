//! DNS provider clients: Cloudflare, Aliyun DNS, Tencent Cloud DNSPod
//! (TC3-HMAC-SHA256 & classic token), Huawei Cloud DNS (in `huaweicloud`)
//! and Generic Webhook.
//!
//! Every network call goes through the Veer host's `net.http.request`
//! capability broker so egress interface binding and `net_access` are enforced.

use std::collections::BTreeMap;
use std::net::IpAddr;

use veer_plugin::js::{self, get as g};
use veer_plugin::{bail, json, Host, Result, Value};

use crate::config::{dnspod_line, Credentials, Profile, Provider, DEFAULT_LINE};
use crate::crypto::{base64_encode, hex_encode, hmac_sha1, hmac_sha256, percent_encode, sha256};
use crate::{huaweicloud, message, request_timeout};

const DEFAULT_CF_BASE: &str = "https://api.cloudflare.com/client/v4";
const DEFAULT_ALIYUN_BASE: &str = "https://alidns.aliyuncs.com";
const DEFAULT_TC3_BASE: &str = "https://dnspod.tencentcloudapi.com";
const DEFAULT_DNSPOD_TOKEN_BASE: &str = "https://dnsapi.cn";
const HTTP_TIMEOUT_MS: u64 = 10_000;
const HTTP_MAX_RESPONSE_BYTES: u64 = 131_072;
/// More would not fit into the response limit.
const ALIYUN_PAGE_SIZE: u64 = 100;
const ALIYUN_MAX_PAGES: u64 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordFamily {
    A,
    Aaaa,
}

impl RecordFamily {
    pub fn record_type(self) -> &'static str {
        match self {
            RecordFamily::A => "A",
            RecordFamily::Aaaa => "AAAA",
        }
    }

    pub fn family_name(self) -> &'static str {
        match self {
            RecordFamily::A => "ipv4",
            RecordFamily::Aaaa => "ipv6",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateOutcome {
    pub family: RecordFamily,
    pub ip: String,
    pub remote_ip: String,
    /// One of `"updated"`, `"created"`, `"unchanged"`, `"checked"`, `"error"`.
    pub result: &'static str,
    pub status_code: i64,
    pub message: String,
    pub duration_ms: u64,
}

impl UpdateOutcome {
    pub fn is_ok(&self) -> bool {
        self.result != "error"
    }

    pub fn to_json(&self) -> Value {
        json!({
            "family": self.family.family_name(),
            "record_type": self.family.record_type(),
            "ip": self.ip,
            "remote_ip": self.remote_ip,
            "result": self.result,
            "status_code": self.status_code,
            "message": self.message,
            "duration_ms": self.duration_ms,
        })
    }
}

pub struct SyncRequest<'a> {
    pub profile: &'a Profile,
    pub creds: &'a Credentials,
    pub egress_interface: &'a str,
    pub family: RecordFamily,
    pub ip: IpAddr,
    pub ipv4_str: &'a str,
    pub ipv6_str: &'a str,
    pub dry_run: bool,
    pub now_ms: u64,
}

pub fn execute(host: &Host, req: &SyncRequest<'_>) -> UpdateOutcome {
    let started = host.monotonic_ms();
    let ip_str = req.ip.to_string();
    let res = match req.profile.provider {
        Provider::Cloudflare => run_cloudflare(host, req, &ip_str),
        Provider::Aliyun => run_aliyun(host, req, &ip_str),
        Provider::Dnspod => run_dnspod(host, req, &ip_str),
        Provider::Huaweicloud => huaweicloud::run(host, req, &ip_str),
        Provider::Webhook => run_webhook(host, req, &ip_str),
    };
    let duration_ms = host.monotonic_ms().saturating_sub(started);
    let shown = |text: &str| message::cut(&req.creds.redact(text), message::MAX_BYTES);
    match res {
        Ok(mut outcome) => {
            outcome.duration_ms = duration_ms;
            outcome.message = shown(&outcome.message);
            outcome
        }
        Err(err) => UpdateOutcome {
            family: req.family,
            ip: ip_str,
            remote_ip: String::new(),
            result: "error",
            status_code: 0,
            message: shown(&err.to_string()),
            duration_ms,
        },
    }
}

pub struct HttpResp {
    pub status_code: i64,
    pub body_text: String,
}

pub fn http_call(
    host: &Host,
    interface: &str,
    method: &str,
    url: &str,
    headers: &BTreeMap<String, String>,
    body_text: Option<&str>,
) -> Result<HttpResp> {
    if interface.is_empty() {
        bail!("no egress interface available for HTTP request");
    }
    let mut req = json!({
        "interface": interface,
        "method": method,
        "url": url,
        "headers": headers,
        "timeout_ms": request_timeout(host, HTTP_TIMEOUT_MS)?,
        "max_response_bytes": HTTP_MAX_RESPONSE_BYTES,
        "follow_redirects": false,
    });
    if let Some(body) = body_text {
        if !body.is_empty() {
            req["body_text"] = json!(body);
        }
    }
    let resp = host.call("net.http.request", json!([req])).map_err(|err| {
        let text = message::shorten_urls(&err.to_string());
        // The address in a bad one can repeat the request's path.
        let end = text.find("Location header").map_or(text.len(), |at| at + "Location header".len());
        veer_plugin::Error::msg(&text[..end])
    })?;
    Ok(HttpResp {
        status_code: g(&resp, "status_code").as_i64().unwrap_or(0),
        body_text: js::text(g(&resp, "body_text")),
    })
}

fn random_nonce(host: &Host, now_ms: u64) -> String {
    if let Ok(val) = host.call("crypto.randomBytes", json!([12])) {
        let hex = js::text(js::or(g(&val, "hex"), &val));
        if !hex.is_empty() {
            return hex;
        }
    }
    format!("veer-{now_ms}-{}", host.monotonic_ns())
}

// =========================================================================
// 1. Cloudflare API v4
// =========================================================================

fn cloudflare_headers(creds: &Credentials) -> Result<BTreeMap<String, String>> {
    let mut headers = BTreeMap::new();
    headers.insert("Accept".to_string(), "application/json".to_string());
    headers.insert("Content-Type".to_string(), "application/json".to_string());
    if !creds.api_token.is_empty() {
        headers.insert("Authorization".to_string(), format!("Bearer {}", creds.api_token));
    } else if !creds.api_email.is_empty() && !creds.api_key.is_empty() {
        headers.insert("X-Auth-Email".to_string(), creds.api_email.clone());
        headers.insert("X-Auth-Key".to_string(), creds.api_key.clone());
    } else {
        bail!("cloudflare credentials are not configured");
    }
    Ok(headers)
}

fn cf_parse_json(resp: &HttpResp, step: &str) -> Result<Value> {
    let parsed: Value = serde_json::from_str(&resp.body_text)
        .map_err(|err| veer_plugin::Error::msg(format!("cloudflare {step}: invalid JSON (HTTP {}): {err}", resp.status_code)))?;
    if !(200..300).contains(&resp.status_code) || js::is_false(g(&parsed, "success")) {
        let detail = js::array(g(&parsed, "errors"))
            .first()
            .map(|e| {
                let code = js::text(g(e, "code"));
                let msg = js::text(g(e, "message"));
                if code.is_empty() { msg } else { format!("[{code}] {msg}") }
            })
            .unwrap_or_default();
        if detail.is_empty() {
            bail!("cloudflare {step} failed with HTTP {}", resp.status_code);
        }
        bail!("cloudflare {step} failed (HTTP {}): {detail}", resp.status_code);
    }
    Ok(parsed)
}

fn run_cloudflare(host: &Host, req: &SyncRequest<'_>, ip_str: &str) -> Result<UpdateOutcome> {
    let headers = cloudflare_headers(req.creds)?;
    let base = if req.profile.api_base.is_empty() {
        DEFAULT_CF_BASE
    } else {
        req.profile.api_base.trim_end_matches('/')
    };
    let (zone_domain, _, fqdn) = req.profile.split_domain();
    if fqdn.is_empty() {
        bail!("cloudflare requires a valid domain");
    }

    let zone_id = if !req.profile.zone_id.is_empty() {
        req.profile.zone_id.clone()
    } else {
        resolve_cloudflare_zone(host, req.egress_interface, base, &headers, &zone_domain, &fqdn)?
    };

    let rec_type = req.family.record_type();
    let list_url = format!("{base}/zones/{}/dns_records?type={rec_type}&name={}", percent_encode(&zone_id), percent_encode(&fqdn));
    let list_resp = http_call(host, req.egress_interface, "GET", &list_url, &headers, None)?;
    let list_json = cf_parse_json(&list_resp, "list records")?;
    let existing = js::array(g(&list_json, "result"))
        .into_iter()
        .find(|item| js::lower(g(item, "name")) == fqdn && js::text(g(item, "type")).eq_ignore_ascii_case(rec_type));

    let remote_ip = existing.as_ref().map(|item| js::text(g(item, "content"))).unwrap_or_default();
    if req.dry_run {
        let msg = if remote_ip.is_empty() {
            format!("record {fqdn} ({rec_type}) not found in zone {zone_id}; would create -> {ip_str}")
        } else if remote_ip == ip_str {
            format!("record {fqdn} ({rec_type}) already matches {ip_str}")
        } else {
            format!("record {fqdn} ({rec_type}) currently {remote_ip}; would update -> {ip_str}")
        };
        return Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip,
            result: "checked",
            status_code: list_resp.status_code,
            message: msg,
            duration_ms: 0,
        });
    }

    let payload = json!({
        "type": rec_type,
        "name": fqdn,
        "content": ip_str,
        "ttl": req.profile.ttl,
        "proxied": req.profile.proxied,
    })
    .to_string();

    if let Some(rec) = existing {
        let rec_id = js::text(g(&rec, "id"));
        let cur_ttl = g(&rec, "ttl").as_u64().unwrap_or(0) as u32;
        let cur_proxied = js::is_true(g(&rec, "proxied"));
        if remote_ip == ip_str && cur_ttl == req.profile.ttl && cur_proxied == req.profile.proxied {
            return Ok(UpdateOutcome {
                family: req.family,
                ip: ip_str.to_string(),
                remote_ip,
                result: "unchanged",
                status_code: list_resp.status_code,
                message: format!("{fqdn} ({rec_type}) already points to {ip_str}"),
                duration_ms: 0,
            });
        }
        // PUT would clear the record's comment and tags.
        let patch_url = format!("{base}/zones/{}/dns_records/{}", percent_encode(&zone_id), percent_encode(&rec_id));
        let patch_resp = http_call(host, req.egress_interface, "PATCH", &patch_url, &headers, Some(&payload))?;
        let _ = cf_parse_json(&patch_resp, "update record")?;
        Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: ip_str.to_string(),
            result: "updated",
            status_code: patch_resp.status_code,
            message: format!("updated {fqdn} ({rec_type}) -> {ip_str}"),
            duration_ms: 0,
        })
    } else {
        let post_url = format!("{base}/zones/{}/dns_records", percent_encode(&zone_id));
        let post_resp = http_call(host, req.egress_interface, "POST", &post_url, &headers, Some(&payload))?;
        let _ = cf_parse_json(&post_resp, "create record")?;
        Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: ip_str.to_string(),
            result: "created",
            status_code: post_resp.status_code,
            message: format!("created {fqdn} ({rec_type}) -> {ip_str}"),
            duration_ms: 0,
        })
    }
}

/// The ID of the zone named `domain` or the closest parent of it. The record's
/// full name comes last: it is a zone of its own when nobody split it right.
fn resolve_cloudflare_zone(
    host: &Host,
    interface: &str,
    base: &str,
    headers: &BTreeMap<String, String>,
    domain: &str,
    fqdn: &str,
) -> Result<String> {
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        bail!("cannot resolve cloudflare zone for '{domain}'");
    }
    let mut candidates: Vec<String> = (0..=labels.len() - 2).map(|start| labels[start..].join(".")).collect();
    if fqdn != domain {
        candidates.push(fqdn.to_string());
    }
    for candidate in candidates {
        let url = format!("{base}/zones?name={}", percent_encode(&candidate));
        let resp = http_call(host, interface, "GET", &url, headers, None)?;
        let parsed = cf_parse_json(&resp, "lookup zone")?;
        if let Some(zone) = js::array(g(&parsed, "result")).first() {
            let id = js::text(g(zone, "id"));
            if !id.is_empty() {
                return Ok(id);
            }
        }
    }
    bail!("cloudflare zone not found for '{fqdn}'")
}

// =========================================================================
// 2. Aliyun DNS (POP RPC v2015-01-09, HMAC-SHA1)
// =========================================================================

/// Signs an Aliyun POP RPC GET request and returns the full query string
/// including `Signature=...`.
pub fn sign_aliyun_query(params: &BTreeMap<String, String>, access_key_secret: &str) -> String {
    let canonical = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let string_to_sign = format!("GET&%2F&{}", percent_encode(&canonical));
    let key = format!("{access_key_secret}&");
    let sig = base64_encode(&hmac_sha1(key.as_bytes(), string_to_sign.as_bytes()));
    format!("{canonical}&Signature={}", percent_encode(&sig))
}

fn aliyun_timestamp(now_ms: u64) -> String {
    // `js::iso_time` returns `YYYY-MM-DDTHH:MM:SS.mmmZ`; Aliyun wants `YYYY-MM-DDTHH:MM:SSZ`.
    let iso = js::iso_time(now_ms);
    if iso.len() >= 19 {
        format!("{}Z", &iso[..19])
    } else {
        "1970-01-01T00:00:00Z".to_string()
    }
}

fn aliyun_rpc(
    host: &Host,
    interface: &str,
    base: &str,
    creds: &Credentials,
    action: &str,
    extra: &[(&str, String)],
    now_ms: u64,
) -> Result<(i64, Value)> {
    if creds.access_key_id.is_empty() || creds.access_key_secret.is_empty() {
        bail!("aliyun credentials are not configured");
    }
    let mut params = BTreeMap::new();
    params.insert("Action".to_string(), action.to_string());
    params.insert("Format".to_string(), "JSON".to_string());
    params.insert("Version".to_string(), "2015-01-09".to_string());
    params.insert("AccessKeyId".to_string(), creds.access_key_id.clone());
    params.insert("SignatureMethod".to_string(), "HMAC-SHA1".to_string());
    params.insert("Timestamp".to_string(), aliyun_timestamp(now_ms));
    params.insert("SignatureVersion".to_string(), "1.0".to_string());
    params.insert("SignatureNonce".to_string(), random_nonce(host, now_ms));
    for (k, v) in extra {
        params.insert((*k).to_string(), v.clone());
    }
    let query = sign_aliyun_query(&params, &creds.access_key_secret);
    let url = format!("{}/?{query}", base.trim_end_matches('/'));
    let headers = BTreeMap::new();
    let resp = http_call(host, interface, "GET", &url, &headers, None)?;
    let parsed: Value = serde_json::from_str(&resp.body_text)
        .map_err(|err| veer_plugin::Error::msg(format!("aliyun {action}: invalid JSON (HTTP {}): {err}", resp.status_code)))?;
    let code = js::text(g(&parsed, "Code"));
    if !(200..300).contains(&resp.status_code) || !code.is_empty() {
        let msg = js::text(g(&parsed, "Message"));
        bail!("aliyun {action} failed (HTTP {}, {code}): {msg}", resp.status_code);
    }
    Ok((resp.status_code, parsed))
}

/// The record of exactly this name and type, and the HTTP status. The keyword
/// finds every name that contains the host name, so the list can be long.
/// There can be one per line: the default line's comes first, and the only one
/// is taken whatever its line is.
fn find_aliyun_record(host: &Host, req: &SyncRequest<'_>, base: &str, domain_name: &str, rr: &str) -> Result<(i64, Option<Value>)> {
    let rec_type = req.family.record_type();
    let mut others = Vec::new();
    for page in 1..=ALIYUN_MAX_PAGES {
        let (status_code, listed) = aliyun_rpc(
            host,
            req.egress_interface,
            base,
            req.creds,
            "DescribeDomainRecords",
            &[
                ("DomainName", domain_name.to_string()),
                ("RRKeyWord", rr.to_string()),
                ("Type", rec_type.to_string()),
                ("PageNumber", page.to_string()),
                ("PageSize", ALIYUN_PAGE_SIZE.to_string()),
            ],
            req.now_ms,
        )?;
        for record in js::array(g(g(&listed, "DomainRecords"), "Record")) {
            if !js::text(g(&record, "RR")).eq_ignore_ascii_case(rr) || !js::text(g(&record, "Type")).eq_ignore_ascii_case(rec_type) {
                continue;
            }
            if matches!(js::lower(g(&record, "Line")).as_str(), "" | "default") {
                return Ok((status_code, Some(record)));
            }
            others.push(record);
        }
        if page * ALIYUN_PAGE_SIZE >= g(&listed, "TotalCount").as_u64().unwrap_or(0) {
            if others.len() > 1 {
                bail!("aliyun has {} {rec_type} records for {} and none on the default line; add one there for DDNS to update", others.len(), req.profile.fqdn());
            }
            return Ok((status_code, others.pop()));
        }
    }
    bail!("aliyun has more than {} {rec_type} records with '{rr}' in their name in {domain_name}", ALIYUN_MAX_PAGES * ALIYUN_PAGE_SIZE)
}

fn run_aliyun(host: &Host, req: &SyncRequest<'_>, ip_str: &str) -> Result<UpdateOutcome> {
    let base = if req.profile.api_base.is_empty() { DEFAULT_ALIYUN_BASE } else { &req.profile.api_base };
    let (domain_name, rr, fqdn) = req.profile.split_domain();
    if domain_name.is_empty() {
        bail!("aliyun requires a valid domain");
    }
    let rec_type = req.family.record_type();
    let (status_code, existing) = find_aliyun_record(host, req, base, &domain_name, &rr)?;
    let remote_ip = existing.as_ref().map(|r| js::text(g(r, "Value"))).unwrap_or_default();

    if req.dry_run {
        let msg = if remote_ip.is_empty() {
            format!("record {fqdn} ({rec_type}) not found on Aliyun; would add -> {ip_str}")
        } else if remote_ip == ip_str {
            format!("record {fqdn} ({rec_type}) already matches {ip_str}")
        } else {
            format!("record {fqdn} ({rec_type}) currently {remote_ip}; would update -> {ip_str}")
        };
        return Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip,
            result: "checked",
            status_code,
            message: msg,
            duration_ms: 0,
        });
    }

    if let Some(rec) = existing {
        let rec_id = js::text(g(&rec, "RecordId"));
        let cur_ttl = g(&rec, "TTL").as_u64().unwrap_or(0) as u32;
        if remote_ip == ip_str && (cur_ttl == 0 || cur_ttl == req.profile.ttl) {
            return Ok(UpdateOutcome {
                family: req.family,
                ip: ip_str.to_string(),
                remote_ip,
                result: "unchanged",
                status_code,
                message: format!("{fqdn} ({rec_type}) already points to {ip_str}"),
                duration_ms: 0,
            });
        }
        let mut changed = vec![
            ("RecordId", rec_id),
            ("RR", rr),
            ("Type", rec_type.to_string()),
            ("Value", ip_str.to_string()),
            ("TTL", req.profile.ttl.to_string()),
        ];
        let line = js::text(g(&rec, "Line"));
        if !line.is_empty() {
            // Without it the record moves to the default line.
            changed.push(("Line", line));
        }
        let (code, _) = aliyun_rpc(host, req.egress_interface, base, req.creds, "UpdateDomainRecord", &changed, req.now_ms)?;
        Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: ip_str.to_string(),
            result: "updated",
            status_code: code,
            message: format!("updated {fqdn} ({rec_type}) -> {ip_str}"),
            duration_ms: 0,
        })
    } else {
        let (code, _) = aliyun_rpc(
            host,
            req.egress_interface,
            base,
            req.creds,
            "AddDomainRecord",
            &[
                ("DomainName", domain_name),
                ("RR", rr),
                ("Type", rec_type.to_string()),
                ("Value", ip_str.to_string()),
                ("TTL", req.profile.ttl.to_string()),
            ],
            req.now_ms,
        )?;
        Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: ip_str.to_string(),
            result: "created",
            status_code: code,
            message: format!("created {fqdn} ({rec_type}) -> {ip_str}"),
            duration_ms: 0,
        })
    }
}

// =========================================================================
// 3. Tencent Cloud DNSPod (TC3-HMAC-SHA256 & classic login_token)
// =========================================================================

/// Computes Tencent Cloud API 3.0 `Authorization` header (TC3-HMAC-SHA256).
pub fn sign_tc3_authorization(
    secret_id: &str,
    secret_key: &str,
    service: &str,
    host_header: &str,
    action: &str,
    payload: &str,
    timestamp_secs: u64,
) -> String {
    let date = utc_date_from_secs(timestamp_secs);
    let content_type = "application/json; charset=utf-8";
    let action_lower = action.to_ascii_lowercase();
    let canonical_headers = format!("content-type:{content_type}\nhost:{host_header}\nx-tc-action:{action_lower}\n");
    let signed_headers = "content-type;host;x-tc-action";
    let hashed_payload = hex_encode(&sha256(payload.as_bytes()));
    let canonical_request = format!("POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}");
    let hashed_canonical = hex_encode(&sha256(canonical_request.as_bytes()));
    let credential_scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!("TC3-HMAC-SHA256\n{timestamp_secs}\n{credential_scope}\n{hashed_canonical}");

    let k_date = hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes());
    let k_service = hmac_sha256(&k_date, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"tc3_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!("TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}")
}

fn utc_date_from_secs(timestamp_secs: u64) -> String {
    let iso = js::iso_time(timestamp_secs.saturating_mul(1000));
    if iso.len() >= 10 {
        iso[..10].to_string()
    } else {
        "1970-01-01".to_string()
    }
}

fn url_host(url: &str) -> String {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.rsplit('@').next().unwrap_or("").to_ascii_lowercase()
}

fn run_dnspod(host: &Host, req: &SyncRequest<'_>, ip_str: &str) -> Result<UpdateOutcome> {
    if !req.creds.secret_id.is_empty() && !req.creds.secret_key.is_empty() {
        run_dnspod_tc3(host, req, ip_str)
    } else if !req.creds.login_token.is_empty() {
        run_dnspod_token(host, req, ip_str)
    } else {
        bail!("dnspod credentials are not configured")
    }
}

/// The record this profile updates, among those of its name and type: there
/// can be one per line, and each profile has its own.
fn dnspod_record_of_line(records: Vec<Value>, name_field: &str, id_field: &str, req: &SyncRequest<'_>) -> Option<Value> {
    let line_of = |record: &Value| {
        let (name, id) = (js::text(g(record, name_field)), js::text(g(record, id_field)));
        // The default line has this ID, whatever its name is.
        let line = if id == "0" { DEFAULT_LINE } else if name.is_empty() { &id } else { &name };
        dnspod_line(line).to_lowercase()
    };
    let line = req.profile.line.to_lowercase();
    records.into_iter().find(|record| line_of(record) == line)
}

fn tc3_call(
    host: &Host,
    interface: &str,
    base: &str,
    creds: &Credentials,
    action: &str,
    body: &Value,
    now_ms: u64,
) -> Result<(i64, Value, String)> {
    let url = format!("{}/", base.trim_end_matches('/'));
    let host_header = url_host(&url);
    let payload = body.to_string();
    let timestamp_secs = now_ms / 1000;
    let auth = sign_tc3_authorization(&creds.secret_id, &creds.secret_key, "dnspod", &host_header, action, &payload, timestamp_secs);

    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_string(), "application/json; charset=utf-8".to_string());
    headers.insert("Authorization".to_string(), auth);
    headers.insert("X-TC-Action".to_string(), action.to_string());
    headers.insert("X-TC-Version".to_string(), "2021-03-23".to_string());
    headers.insert("X-TC-Timestamp".to_string(), timestamp_secs.to_string());

    let resp = http_call(host, interface, "POST", &url, &headers, Some(&payload))?;
    let parsed: Value = serde_json::from_str(&resp.body_text)
        .map_err(|err| veer_plugin::Error::msg(format!("dnspod {action}: invalid JSON (HTTP {}): {err}", resp.status_code)))?;
    let response = g(&parsed, "Response");
    let err_obj = g(response, "Error");
    let err_code = js::text(g(err_obj, "Code"));
    if !(200..300).contains(&resp.status_code) {
        let msg = js::text(g(err_obj, "Message"));
        bail!("dnspod {action} failed (HTTP {}, {err_code}): {msg}", resp.status_code);
    }
    Ok((resp.status_code, response.clone(), err_code))
}

fn run_dnspod_tc3(host: &Host, req: &SyncRequest<'_>, ip_str: &str) -> Result<UpdateOutcome> {
    let base = if req.profile.api_base.is_empty() { DEFAULT_TC3_BASE } else { &req.profile.api_base };
    let (domain, sub_domain, fqdn) = req.profile.split_domain();
    if domain.is_empty() {
        bail!("dnspod requires a valid domain");
    }
    let rec_type = req.family.record_type();
    let (status_code, resp, err_code) = tc3_call(
        host,
        req.egress_interface,
        base,
        req.creds,
        "DescribeRecordList",
        &json!({
            "Domain": domain,
            "Subdomain": sub_domain,
            "RecordType": rec_type,
        }),
        req.now_ms,
    )?;

    let existing = if err_code == "ResourceNotFound.NoDataOfRecord" {
        None
    } else if !err_code.is_empty() {
        let msg = js::text(g(g(&resp, "Error"), "Message"));
        bail!("dnspod DescribeRecordList failed ({err_code}): {msg}");
    } else {
        let mut records = js::array(g(&resp, "RecordList"));
        records.retain(|r| js::text(g(r, "Name")).eq_ignore_ascii_case(&sub_domain) && js::text(g(r, "Type")).eq_ignore_ascii_case(rec_type));
        dnspod_record_of_line(records, "Line", "LineId", req)
    };

    let remote_ip = existing.as_ref().map(|r| js::text(g(r, "Value"))).unwrap_or_default();
    if req.dry_run {
        let msg = if remote_ip.is_empty() {
            format!("record {fqdn} ({rec_type}) not found on DNSPod; would create -> {ip_str}")
        } else if remote_ip == ip_str {
            format!("record {fqdn} ({rec_type}) already matches {ip_str}")
        } else {
            format!("record {fqdn} ({rec_type}) currently {remote_ip}; would update -> {ip_str}")
        };
        return Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip,
            result: "checked",
            status_code,
            message: msg,
            duration_ms: 0,
        });
    }

    if let Some(rec) = existing {
        let rec_id = g(&rec, "RecordId").as_u64().unwrap_or(0);
        let cur_ttl = g(&rec, "TTL").as_u64().unwrap_or(0) as u32;
        if remote_ip == ip_str && (cur_ttl == 0 || cur_ttl == req.profile.ttl) {
            return Ok(UpdateOutcome {
                family: req.family,
                ip: ip_str.to_string(),
                remote_ip,
                result: "unchanged",
                status_code,
                message: format!("{fqdn} ({rec_type}) already points to {ip_str}"),
                duration_ms: 0,
            });
        }
        let line = {
            let cur_line = js::text(g(&rec, "Line"));
            if !cur_line.is_empty() { cur_line } else { req.profile.line.clone() }
        };
        let (code, mod_resp, mod_err) = tc3_call(
            host,
            req.egress_interface,
            base,
            req.creds,
            "ModifyRecord",
            &json!({
                "Domain": domain,
                "RecordId": rec_id,
                "SubDomain": sub_domain,
                "RecordType": rec_type,
                "RecordLine": line,
                "Value": ip_str,
                "TTL": req.profile.ttl,
            }),
            req.now_ms,
        )?;
        if !mod_err.is_empty() {
            bail!("dnspod ModifyRecord failed ({mod_err}): {}", js::text(g(g(&mod_resp, "Error"), "Message")));
        }
        Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: ip_str.to_string(),
            result: "updated",
            status_code: code,
            message: format!("updated {fqdn} ({rec_type}) -> {ip_str}"),
            duration_ms: 0,
        })
    } else {
        let (code, add_resp, add_err) = tc3_call(
            host,
            req.egress_interface,
            base,
            req.creds,
            "CreateRecord",
            &json!({
                "Domain": domain,
                "SubDomain": sub_domain,
                "RecordType": rec_type,
                "RecordLine": req.profile.line,
                "Value": ip_str,
                "TTL": req.profile.ttl,
            }),
            req.now_ms,
        )?;
        if !add_err.is_empty() {
            bail!("dnspod CreateRecord failed ({add_err}): {}", js::text(g(g(&add_resp, "Error"), "Message")));
        }
        Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: ip_str.to_string(),
            result: "created",
            status_code: code,
            message: format!("created {fqdn} ({rec_type}) -> {ip_str}"),
            duration_ms: 0,
        })
    }
}

fn dnspod_token_call(
    host: &Host,
    interface: &str,
    base: &str,
    endpoint: &str,
    params: &[(&str, &str)],
) -> Result<(i64, Value, String)> {
    let url = format!("{}/{}", base.trim_end_matches('/'), endpoint);
    let body = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut headers = BTreeMap::new();
    headers.insert("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string());
    let resp = http_call(host, interface, "POST", &url, &headers, Some(&body))?;
    let parsed: Value = serde_json::from_str(&resp.body_text)
        .map_err(|err| veer_plugin::Error::msg(format!("dnspod {endpoint}: invalid JSON (HTTP {}): {err}", resp.status_code)))?;
    let code = js::text(g(g(&parsed, "status"), "code"));
    if !(200..300).contains(&resp.status_code) {
        bail!("dnspod {endpoint} failed with HTTP {}", resp.status_code);
    }
    Ok((resp.status_code, parsed, code))
}

fn run_dnspod_token(host: &Host, req: &SyncRequest<'_>, ip_str: &str) -> Result<UpdateOutcome> {
    let base = if req.profile.api_base.is_empty() { DEFAULT_DNSPOD_TOKEN_BASE } else { &req.profile.api_base };
    let (domain, sub_domain, fqdn) = req.profile.split_domain();
    if domain.is_empty() {
        bail!("dnspod requires a valid domain");
    }
    let rec_type = req.family.record_type();
    let (status_code, parsed, code) = dnspod_token_call(
        host,
        req.egress_interface,
        base,
        "Record.List",
        &[
            ("login_token", &req.creds.login_token),
            ("format", "json"),
            ("domain", &domain),
            ("sub_domain", &sub_domain),
            ("record_type", rec_type),
        ],
    )?;
    let existing = if code == "10" {
        None
    } else if code != "1" {
        bail!("dnspod Record.List failed (code {code}): {}", js::text(g(g(&parsed, "status"), "message")));
    } else {
        let mut records = js::array(g(&parsed, "records"));
        records.retain(|r| js::text(g(r, "name")).eq_ignore_ascii_case(&sub_domain) && js::text(g(r, "type")).eq_ignore_ascii_case(rec_type));
        dnspod_record_of_line(records, "line", "line_id", req)
    };

    let remote_ip = existing.as_ref().map(|r| js::text(g(r, "value"))).unwrap_or_default();
    if req.dry_run {
        let msg = if remote_ip.is_empty() {
            format!("record {fqdn} ({rec_type}) not found on DNSPod; would create -> {ip_str}")
        } else if remote_ip == ip_str {
            format!("record {fqdn} ({rec_type}) already matches {ip_str}")
        } else {
            format!("record {fqdn} ({rec_type}) currently {remote_ip}; would update -> {ip_str}")
        };
        return Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip,
            result: "checked",
            status_code,
            message: msg,
            duration_ms: 0,
        });
    }

    let ttl_str = req.profile.ttl.to_string();
    if let Some(rec) = existing {
        let rec_id = js::text(g(&rec, "id"));
        let cur_ttl = js::text(g(&rec, "ttl")).parse().unwrap_or(0);
        if remote_ip == ip_str && (cur_ttl == 0 || cur_ttl == req.profile.ttl) {
            return Ok(UpdateOutcome {
                family: req.family,
                ip: ip_str.to_string(),
                remote_ip,
                result: "unchanged",
                status_code,
                message: format!("{fqdn} ({rec_type}) already points to {ip_str}"),
                duration_ms: 0,
            });
        }
        let line = {
            let cur_line = js::text(g(&rec, "line"));
            if !cur_line.is_empty() { cur_line } else { req.profile.line.clone() }
        };
        let (http_code, mod_json, mod_code) = dnspod_token_call(
            host,
            req.egress_interface,
            base,
            "Record.Modify",
            &[
                ("login_token", &req.creds.login_token),
                ("format", "json"),
                ("domain", &domain),
                ("record_id", &rec_id),
                ("sub_domain", &sub_domain),
                ("record_type", rec_type),
                ("record_line", &line),
                ("value", ip_str),
                ("ttl", &ttl_str),
            ],
        )?;
        if mod_code != "1" {
            bail!("dnspod Record.Modify failed (code {mod_code}): {}", js::text(g(g(&mod_json, "status"), "message")));
        }
        Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: ip_str.to_string(),
            result: "updated",
            status_code: http_code,
            message: format!("updated {fqdn} ({rec_type}) -> {ip_str}"),
            duration_ms: 0,
        })
    } else {
        let (http_code, add_json, add_code) = dnspod_token_call(
            host,
            req.egress_interface,
            base,
            "Record.Create",
            &[
                ("login_token", &req.creds.login_token),
                ("format", "json"),
                ("domain", &domain),
                ("sub_domain", &sub_domain),
                ("record_type", rec_type),
                ("record_line", &req.profile.line),
                ("value", ip_str),
                ("ttl", &ttl_str),
            ],
        )?;
        if add_code != "1" {
            bail!("dnspod Record.Create failed (code {add_code}): {}", js::text(g(g(&add_json, "status"), "message")));
        }
        Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: ip_str.to_string(),
            result: "created",
            status_code: http_code,
            message: format!("created {fqdn} ({rec_type}) -> {ip_str}"),
            duration_ms: 0,
        })
    }
}

// =========================================================================
// 4. Generic Webhook
// =========================================================================

pub fn render_template(template: &str, req: &SyncRequest<'_>, ip_str: &str, encode_values: bool) -> String {
    let (zone, rr, fqdn) = req.profile.split_domain();
    let val = |raw: &str| if encode_values { percent_encode(raw) } else { raw.to_string() };
    template
        .replace("{ip}", &val(ip_str))
        .replace("{ip_encoded}", &percent_encode(ip_str))
        .replace("{ipv4}", &val(req.ipv4_str))
        .replace("{ipv6}", &val(req.ipv6_str))
        .replace("{domain}", &val(&req.profile.domain))
        .replace("{zone}", &val(&zone))
        .replace("{record}", &val(&rr))
        .replace("{fqdn}", &val(&fqdn))
        .replace("{type}", req.family.record_type())
        .replace("{ttl}", &req.profile.ttl.to_string())
        .replace("{token}", &val(&req.creds.secret_token))
}

fn run_webhook(host: &Host, req: &SyncRequest<'_>, ip_str: &str) -> Result<UpdateOutcome> {
    let secret_url = !req.creds.webhook_url.is_empty();
    let raw_url = if secret_url {
        &req.creds.webhook_url
    } else if !req.profile.webhook_url.is_empty() {
        &req.profile.webhook_url
    } else {
        bail!("webhook_url is not configured (set it in the profile or encrypted credentials)");
    };

    let url = render_template(raw_url, req, ip_str, true);
    let method = req.profile.webhook_method.as_str();
    // Of the template: a token in the rendered one would not be redacted in
    // lower case.
    let target_host = url_host(raw_url);

    if req.dry_run {
        return Ok(UpdateOutcome {
            family: req.family,
            ip: ip_str.to_string(),
            remote_ip: String::new(),
            result: "checked",
            status_code: 0,
            message: format!("dry-run ready: {method} {target_host} ({} -> {ip_str})", req.family.record_type()),
            duration_ms: 0,
        });
    }

    let mut headers = BTreeMap::new();
    for (k, v) in &req.profile.webhook_headers {
        headers.insert(k.clone(), render_template(v, req, ip_str, false));
    }
    if !req.creds.auth_header_name.is_empty() && !req.creds.auth_header_value.is_empty() {
        headers.insert(
            req.creds.auth_header_name.clone(),
            render_template(&req.creds.auth_header_value, req, ip_str, false),
        );
    } else if !req.creds.basic_user.is_empty() {
        let raw_auth = format!("{}:{}", req.creds.basic_user, req.creds.basic_password);
        headers.insert("Authorization".to_string(), format!("Basic {}", base64_encode(raw_auth.as_bytes())));
    }

    let body = if method == "GET" {
        None
    } else {
        headers.entry("Content-Type".to_string()).or_insert_with(|| req.profile.webhook_content_type.clone());
        let rendered = if req.profile.webhook_body.is_empty() {
            let (zone, rr, fqdn) = req.profile.split_domain();
            json!({
                "ip": ip_str,
                "ipv4": req.ipv4_str,
                "ipv6": req.ipv6_str,
                "domain": req.profile.domain,
                "zone": zone,
                "record": rr,
                "fqdn": fqdn,
                "type": req.family.record_type(),
                "ttl": req.profile.ttl,
            })
            .to_string()
        } else {
            render_template(&req.profile.webhook_body, req, ip_str, false)
        };
        Some(rendered)
    };

    let resp = http_call(host, req.egress_interface, method, &url, &headers, body.as_deref())?;
    if !(200..300).contains(&resp.status_code) {
        if secret_url {
            // An error page usually repeats the path, which can hold a key.
            bail!("webhook returned HTTP {}", resp.status_code);
        }
        // Redacted before the cut, which could leave a part of a secret.
        let preview: String = req.creds.redact(&resp.body_text).chars().take(160).collect();
        bail!("webhook returned HTTP {}: {preview}", resp.status_code);
    }
    if !req.profile.webhook_expect.is_empty() && !resp.body_text.contains(&req.profile.webhook_expect) {
        bail!("webhook response did not contain expected marker '{}'", req.profile.webhook_expect);
    }
    Ok(UpdateOutcome {
        family: req.family,
        ip: ip_str.to_string(),
        remote_ip: ip_str.to_string(),
        result: "updated",
        status_code: resp.status_code,
        message: format!("webhook {method} {target_host} succeeded (HTTP {}) -> {ip_str}", resp.status_code),
        duration_ms: 0,
    })
}
