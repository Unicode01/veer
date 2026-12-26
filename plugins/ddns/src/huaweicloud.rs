//! Huawei Cloud DNS: API v2, requests signed with SDK-HMAC-SHA256.
//!
//! - Signature: <https://support.huaweicloud.com/devg-apisign/api-sign-algorithm-001.html>
//! - Zones: <https://support.huaweicloud.com/api-dns/dns_api_62003.html>
//! - Record sets: <https://support.huaweicloud.com/api-dns/ListRecordSetsByZone.html>,
//!   `CreateRecordSet.html`, `UpdateRecordSet.html`

use std::collections::BTreeMap;
use std::net::IpAddr;

use veer_plugin::js::{self, get as g};
use veer_plugin::{bail, json, Host, Result, Value};

use crate::crypto::{hex_encode, hmac_sha256, percent_encode, sha256};
use crate::providers::{http_call, SyncRequest, UpdateOutcome};

/// Public zones are global: this endpoint has them for every region.
const DEFAULT_BASE: &str = "https://dns.myhuaweicloud.com";
/// The API allows 500 a page, but those can exceed the response limit.
const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 20;

/// The `Authorization` header of a request whose only signed header is
/// `X-Sdk-Date`, as in Huawei's own SDK. `query` is the canonical one: sorted
/// by name, each part percent-encoded.
pub fn sign_authorization(access_key: &str, secret_key: &str, method: &str, path: &str, query: &str, body: &str, sdk_date: &str) -> String {
    // The signed path ends in a slash, the requested one need not.
    let path = format!("{}/", path.trim_end_matches('/'));
    let hashed_body = hex_encode(&sha256(body.as_bytes()));
    let canonical = format!("{method}\n{path}\n{query}\nx-sdk-date:{sdk_date}\n\nx-sdk-date\n{hashed_body}");
    let string_to_sign = format!("SDK-HMAC-SHA256\n{sdk_date}\n{}", hex_encode(&sha256(canonical.as_bytes())));
    let signature = hex_encode(&hmac_sha256(secret_key.as_bytes(), string_to_sign.as_bytes()));
    format!("SDK-HMAC-SHA256 Access={access_key}, SignedHeaders=x-sdk-date, Signature={signature}")
}

/// `20060102T150405Z`
fn sdk_date(now_ms: u64) -> String {
    let iso = js::iso_time(now_ms).replace(['-', ':'], "");
    format!("{}Z", iso.split('.').next().unwrap_or_default())
}

struct Api<'a> {
    host: &'a Host,
    req: &'a SyncRequest<'a>,
}

impl Api<'_> {
    fn call(&self, step: &str, method: &str, path: &str, query: &BTreeMap<&str, String>, body: Option<&Value>) -> Result<(i64, Value)> {
        let creds = self.req.creds;
        let query = query.iter().map(|(name, value)| format!("{}={}", percent_encode(name), percent_encode(value))).collect::<Vec<_>>().join("&");
        let body = body.map(Value::to_string).unwrap_or_default();
        let date = sdk_date(self.req.now_ms);
        let auth = sign_authorization(&creds.huawei_access_key, &creds.huawei_secret_key, method, path, &query, &body, &date);

        let mut headers = BTreeMap::from([("X-Sdk-Date".to_string(), date), ("Authorization".to_string(), auth)]);
        if !body.is_empty() {
            headers.insert("Content-Type".to_string(), "application/json".to_string());
        }
        let base = if self.req.profile.api_base.is_empty() { DEFAULT_BASE } else { self.req.profile.api_base.trim_end_matches('/') };
        let mark = if query.is_empty() { "" } else { "?" };
        let resp = http_call(self.host, self.req.egress_interface, method, &format!("{base}{path}{mark}{query}"), &headers, Some(&body))?;

        let status = resp.status_code;
        let parsed = serde_json::from_str::<Value>(&resp.body_text);
        if !(200..300).contains(&status) {
            let parsed = parsed.unwrap_or_default();
            // The DNS service answers {code, message}, the gateway in front of
            // it {error_code, error_msg}.
            let code = js::text(js::or(g(&parsed, "code"), g(&parsed, "error_code")));
            let message = js::text(js::or(g(&parsed, "message"), g(&parsed, "error_msg")));
            let detail = [code, message].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(": ");
            let detail = if detail.is_empty() { String::new() } else { format!(": {detail}") };
            let hint = if status == 401 { " (check the access key, the secret key and the system clock)" } else { "" };
            bail!("huaweicloud {step} failed (HTTP {status}){detail}{hint}");
        }
        match parsed {
            Ok(parsed) => Ok((status, parsed)),
            Err(err) => bail!("huaweicloud {step}: invalid JSON (HTTP {status}): {err}"),
        }
    }

    /// The entries of a paged list that `keep` accepts, and the HTTP status.
    /// The API's name filter finds every name that contains the given one.
    fn list(&self, step: &str, path: &str, key: &str, filter: [(&str, &str); 2], keep: impl Fn(&Value) -> bool) -> Result<(i64, Vec<Value>)> {
        let mut query: BTreeMap<&str, String> = filter.into_iter().map(|(name, value)| (name, value.to_string())).collect();
        query.insert("limit", PAGE_SIZE.to_string());
        let mut found = Vec::new();
        for page in 0..MAX_PAGES {
            query.insert("offset", (page * PAGE_SIZE).to_string());
            let (status, listed) = self.call(step, "GET", path, &query, None)?;
            let Some(entries) = g(&listed, key).as_array() else {
                bail!("huaweicloud {step}: no '{key}' in the answer (HTTP {status})");
            };
            found.extend(entries.iter().filter(|entry| keep(entry)).cloned());
            if entries.len() < PAGE_SIZE {
                return Ok((status, found));
            }
        }
        bail!("huaweicloud {step}: more than {} entries match", MAX_PAGES * PAGE_SIZE)
    }

    /// The ID of the closest public zone that holds the record's name. The
    /// profile's domain may be a parent of it, where nobody looks the name up.
    fn zone_id(&self) -> Result<String> {
        let profile = self.req.profile;
        if !profile.zone_id.is_empty() {
            return Ok(profile.zone_id.clone());
        }
        let fqdn = profile.fqdn();
        // Every candidate contains the last two labels.
        let shortest = fqdn.rmatch_indices('.').nth(1).map_or(fqdn.as_str(), |(dot, _)| &fqdn[dot + 1..]);
        let holds = |zone: &Value| {
            let name = dns_name(zone);
            fqdn == name || fqdn.strip_suffix(&name).is_some_and(|rest| rest.ends_with('.'))
        };
        let (_, zones) = self.list("lookup zone", "/v2/zones", "zones", [("type", "public"), ("name", shortest)], holds)?;
        match zones.iter().max_by_key(|zone| dns_name(zone).len()).map(|zone| js::text(g(zone, "id"))) {
            Some(id) if !id.is_empty() => Ok(id),
            _ => bail!("huaweicloud zone not found for '{fqdn}'"),
        }
    }
}

/// An entry's name without the trailing dot.
fn dns_name(entry: &Value) -> String {
    js::lower(g(entry, "name")).trim_end_matches('.').to_string()
}

pub fn run(host: &Host, req: &SyncRequest<'_>, ip_str: &str) -> Result<UpdateOutcome> {
    if req.creds.huawei_access_key.is_empty() || req.creds.huawei_secret_key.is_empty() {
        bail!("huaweicloud credentials are not configured");
    }
    let api = Api { host, req };
    let fqdn = req.profile.fqdn();
    let rec_type = req.family.record_type();
    let ttl = req.profile.ttl;
    let records_path = format!("/v2/zones/{}/recordsets", percent_encode(&api.zone_id()?));
    let ours = |entry: &Value| dns_name(entry) == fqdn && js::text(g(entry, "type")) == rec_type;
    let (listed_status, found) = api.list("list records", &records_path, "recordsets", [("type", rec_type), ("name", &fqdn)], ours)?;
    if found.len() > 1 {
        // One per resolution line, and v2 does not say which is which.
        bail!("huaweicloud has {} record sets for {fqdn} ({rec_type}); keep only one for DDNS to update", found.len());
    }
    let existing = found.first();
    let values: Vec<String> = existing.map(|set| js::array(g(set, "records")).iter().map(js::text).collect()).unwrap_or_default();
    let remote_ip = values.join(", ");
    // The service may write an IPv6 address differently.
    let current = matches!(values.as_slice(), [value] if value.parse::<IpAddr>() == Ok(req.ip));

    let outcome = |result: &'static str, remote_ip: String, status_code: i64, message: String| UpdateOutcome {
        family: req.family,
        ip: ip_str.to_string(),
        remote_ip,
        result,
        status_code,
        message,
        duration_ms: 0,
    };
    if req.dry_run {
        let message = if existing.is_none() {
            format!("record {fqdn} ({rec_type}) not found on Huawei Cloud; would create -> {ip_str}")
        } else if current {
            format!("record {fqdn} ({rec_type}) already matches {ip_str}")
        } else {
            format!("record {fqdn} ({rec_type}) currently {remote_ip}; would update -> {ip_str}")
        };
        return Ok(outcome("checked", remote_ip, listed_status, message));
    }

    let payload = json!({
        "name": format!("{fqdn}."),
        "type": rec_type,
        "ttl": ttl,
        "records": [ip_str],
    });
    let Some(set) = existing else {
        let (status, _) = api.call("create record", "POST", &records_path, &BTreeMap::new(), Some(&payload))?;
        return Ok(outcome("created", ip_str.to_string(), status, format!("created {fqdn} ({rec_type}) -> {ip_str}")));
    };
    if current && g(set, "ttl").as_u64() == Some(u64::from(ttl)) {
        return Ok(outcome("unchanged", remote_ip, listed_status, format!("{fqdn} ({rec_type}) already points to {ip_str}")));
    }
    let id = js::text(g(set, "id"));
    if id.is_empty() {
        bail!("huaweicloud list records: the record set of {fqdn} ({rec_type}) has no ID");
    }
    let path = format!("{records_path}/{}", percent_encode(&id));
    let (status, _) = api.call("update record", "PUT", &path, &BTreeMap::new(), Some(&payload))?;
    Ok(outcome("updated", ip_str.to_string(), status, format!("updated {fqdn} ({rec_type}) -> {ip_str}")))
}
