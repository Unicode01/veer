# Design of the Bundled DDNS Plugin

English | [简体中文](DESIGN.zh-CN.md)

- Plugin ID: `ddns`
- Type: `control` (a native Rust shared library, `worker: "shared"`)
- Stability: `lab`

## 1. Goals and scope

`ddns` listens for address changes of the machine's network interfaces (`net.addr` / `net.link`) and state changes of `wan_core` (`resource.changed`), and updates the remote DNS records automatically when the public IPv4/IPv6 address changes or the check interval is due.

Supported providers:

1. **Cloudflare** (API v4): API Token and Global Key, automatic lookup of the Zone ID by domain suffix, automatic creation or in-place update of `A`/`AAAA`, TTL (including `1` for automatic) and the `proxied` switch.
2. **Alibaba Cloud DNS** (Alidns RPC `2015-01-09`): canonical encoding by RFC 3986 and the POP signature with `HMAC-SHA1` + Base64 in pure Rust, with support for `DescribeDomainRecords` / `UpdateDomainRecord` / `AddDomainRecord`.
3. **Tencent Cloud DNSPod**: both the Tencent Cloud API 3.0 (`dnspod.tencentcloudapi.com`, signed with `TC3-HMAC-SHA256`) and the classic DNSPod token (`dnsapi.cn`, `id,token`).
4. **Huawei Cloud DNS** (API v2, signed with `SDK-HMAC-SHA256`): lookup of the public zone, then creation or in-place update of the `A`/`AAAA` record set (chapter 5).
5. **Generic webhook**: `GET`/`POST`/`PUT`/`PATCH` with the template variables `{ip}`, `{ip_encoded}`, `{ipv4}`, `{ipv6}`, `{domain}`, `{zone}`, `{record}`, `{fqdn}`, `{type}`, `{ttl}` and `{token}`, custom headers, Basic Auth and a check of the response for a substring.

## 2. Credentials and read-only mode

- All sensitive credentials (API Token, AccessKey Secret, SecretKey, Secret Access Key, Login Token, webhook URLs with keys / the auth header / the Basic password / `{token}`) are written into the host's encrypted store with the `set_credentials` action, as `secret.set("cred_<key>", ...)`, and never into `profiles`, `status`, KV or logs.
- Error messages and history records go through `Credentials::redact()` before they are written; secrets of length ≥ 4 that occur in them are replaced by `[redacted]`.
- Read-only mode (`control.read_only.v1`):
  - `status`, `interfaces` and `test_profile` (a dry run that only checks) are declared as `runtime_query`; they still work in read-only mode and write neither to the host nor to the remote DNS.
  - `set_credentials`, `delete_profile` and `trigger_update` are declared as `runtime_apply` and also check `msg.request_read_only()` at the start of the handler.

## 3. Events and scheduling

- Subscribes to `net.addr`, `net.link` and `resource.changed` (`wan_core/status`) and merges bursts of events with the one-shot 500 ms timer `ddns_event` (`arm_once`).
- Updates in the background are dispatched to a separate instance with `worker.dispatch("ddns_sync", "onSyncWork", ...)`, so that a slow remote API does not block the main instance; when done, it sets the timer `ddns_work_done` to make the main instance store state and history, with a 30-second `ddns_watchdog` as the safety net. One profile has one update at a time: a manual update during a job runs after it, and so does a check for an address that changed meanwhile.
- The requests of one handler take at most 16 seconds together, and 20 with the handlers it waited for. The host stops a plugin whose handler takes 20 seconds, or 22 with the wait, and with it the other plugins in the same process.
- An address counts as sent only for the target it was sent to (provider, domain, record, zone, TTL, line, webhook request, and the credentials by the time they were saved). After a change of the profile or a new key the provider is asked again, also when the address is the same; a digest of the target is kept with the state.
- Failures back off exponentially (from 15 seconds, doubled up to 15 minutes); after a success the normal check interval applies again (it can be set to `0` for updates by events only).

## 4. Notes on the host SDK and its limits

- The present host SDK has `crypto.md5` / `crypto.randomBytes` / `crypto.sha256File` but no `crypto.hmacSha1` / `crypto.hmacSha256`; the plugin has its own `SHA-1`/`SHA-256`/`HMAC` in pure Rust without external dependencies (with unit tests on the standard RFC/NIST vectors), so `crates/` needs no change.
- `net.http.request` forbids an explicit `Host` header (the host sends it by the URL); the canonical headers of the Tencent Cloud TC3 signature get `host:<hostname>` from the host name of the URL when the signature is computed, and `Host` is not passed again in the map of request headers.

## 5. Huawei Cloud DNS

- Endpoint: `https://dns.myhuaweicloud.com`. Public zones are global; the documentation names `cn-north-4` (China) and `ap-southeast-3` (international site) as the regions to call. A regional endpoint such as `https://dns.ap-southeast-3.myhuaweicloud.com` goes into the profile's API address.
- Signature: one HMAC-SHA256 with the Secret Access Key over the hash of the canonical request; the signed path ends in a slash even if the requested one does not. Only `X-Sdk-Date` is signed, as in Huawei's own SDK, so a proxy in front of the API may change `Host` and prefix the path. The gateway refuses a clock that is more than 15 minutes off with HTTP 401; the error message says to check it.
- Zone: `GET /v2/zones?type=public&name=<last two labels>` finds every candidate at once. The name filter matches parts of names, so the plugin compares whole names itself and takes the longest zone that holds the record's full name. A Zone ID in the profile saves the request.
- Record set: `GET /v2/zones/{zone_id}/recordsets?type=&name=` is compared the same way, 100 entries a page. Then `POST` creates it or `PUT` changes its value and TTL; both answer 202. A set with several values is reduced to the current address.
- Several record sets of the same name and type (one per resolution line) are an error: v2 does not list the line, and picking one could change the wrong line.
- Errors come in two shapes, `{code, message}` from the DNS service and `{error_code, error_msg}` from the gateway. An answer without the list is an error, never an empty list, so nothing is created by mistake.
- A sub-user needs `dns:zone:list`, `dns:recordset:list`, `dns:recordset:create` and `dns:recordset:update`.
- Tested with the signature vectors of Huawei's Go SDK and against a simulated API, not with a real account.
