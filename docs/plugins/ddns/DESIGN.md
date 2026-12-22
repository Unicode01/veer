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
4. **Generic webhook**: `GET`/`POST`/`PUT`/`PATCH` with the template variables `{ip}`, `{ip_encoded}`, `{ipv4}`, `{ipv6}`, `{domain}`, `{zone}`, `{record}`, `{fqdn}`, `{type}`, `{ttl}` and `{token}`, custom headers, Basic Auth and a check of the response for a substring.

## 2. Credentials and read-only mode

- All sensitive credentials (API Token, AccessKey Secret, SecretKey, Login Token, webhook URLs with keys / the auth header / the Basic password / `{token}`) are written into the host's encrypted store with the `set_credentials` action, as `secret.set("cred_<key>", ...)`, and never into `profiles`, `status`, KV or logs.
- Error messages and history records go through `Credentials::redact()` before they are written; secrets of length ≥ 4 that occur in them are replaced by `[redacted]`.
- Read-only mode (`control.read_only.v1`):
  - `status`, `interfaces` and `test_profile` (a dry run that only checks) are declared as `runtime_query`; they still work in read-only mode and write neither to the host nor to the remote DNS.
  - `set_credentials`, `delete_profile` and `trigger_update` are declared as `runtime_apply` and also check `msg.request_read_only()` at the start of the handler.

## 3. Events and scheduling

- Subscribes to `net.addr`, `net.link` and `resource.changed` (`wan_core/status`) and merges bursts of events with the one-shot 500 ms timer `ddns_event` (`arm_once`).
- Updates in the background are dispatched to a separate instance with `worker.dispatch("ddns_sync", "onSyncWork", ...)`, so that a slow remote API does not block the main instance; when done, it sets the timer `ddns_work_done` to make the main instance store state and history, with a 30-second `ddns_watchdog` as the safety net.
- An address counts as sent only for the target it was sent to (provider, record, zone, TTL, line, webhook request). After a change of the profile the provider is asked again, also when the address is the same; a digest of the target is kept with the state.
- Failures back off exponentially (from 15 seconds, doubled up to 15 minutes); after a success the normal check interval applies again (it can be set to `0` for updates by events only).

## 4. Notes on the host SDK and its limits

- The present host SDK has `crypto.md5` / `crypto.randomBytes` / `crypto.sha256File` but no `crypto.hmacSha1` / `crypto.hmacSha256`; the plugin has its own `SHA-1`/`SHA-256`/`HMAC` in pure Rust without external dependencies (with unit tests on the standard RFC/NIST vectors), so `crates/` needs no change.
- `net.http.request` forbids an explicit `Host` header (the host sends it by the URL); the canonical headers of the Tencent Cloud TC3 signature get `host:<hostname>` from the host name of the URL when the signature is computed, and `Host` is not passed again in the map of request headers.
