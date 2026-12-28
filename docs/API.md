# API Reference

English | [简体中文](API.zh-CN.md)

This document is for developers who connect Veer to other systems, for example:

- your own operations platform
- a CMDB or resource orchestration system
- scripts that provision virtual machines
- ticket systems, automation scripts, internal consoles
- n8n, Dify, Flowise or agents of your own

Veer's API is more than rule forwarding. It also covers:

- rules, sites and port ranges
- Egress NAT
- managed networks
- fixed DHCPv4 reservations of managed networks
- IPv6 Assignment
- observing workers, statistics and the kernel runtime

## Basics

- Base URL: `http://<host>:<web_port>`
- Default port: `8080`
- API prefix: `/api`
- Authentication: `Authorization: Bearer <api_key>` (scripts and integrations); the WebUI uses the session cookie it gets by signing in, see [Web sign-in and sessions](#web-sign-in-and-sessions)
- One key for everything: the API Key also covers plugin administration and backups with secrets; there is no second token of that kind
- Read-only keys: up to 64 named keys for monitoring and scripts, each revoked on its own; they read a fixed list of endpoints and change nothing, see [Read-only keys](#read-only-keys)
- Writes use `application/json` by default
- Health endpoints: `/healthz` and `/readyz`, without the `/api` prefix
- Prometheus endpoint: `/metrics`, without the `/api` prefix but still with a Bearer token
- Profiling endpoint: `/debug/pprof/`, without the `/api` prefix but still with a Bearer token
- Local API socket: `api.sock` in the install directory, for root on the host only; the `veer` command uses it, see [Local API socket and command line](#local-api-socket-and-command-line)
- Read-only mode: while it is on, every write over the network returns `423`, see [Read-only mode](#read-only-mode)
- Compression: when the client sends `Accept-Encoding: gzip`, text responses such as JSON, HTML, CSS and JavaScript are returned with gzip (`Content-Encoding: gzip`); responses below about 1.4 KB and the local API socket are not compressed

The API Key comes from `config.json`:

```json
{
  "web_port": 8080,
  "api_key": "replace-with-a-real-random-key"
}
```

Note:

- `api_key` must not be empty
- The program refuses the example placeholders `change-me-to-a-secure-api-key` and `change-me-to-a-secure-token`
- `api_key` may not contain whitespace or control characters
- Configurations of earlier versions name the key `web_token` / `web_token_sha256`: they load as they are (the same key, nothing to change in clients), and holding both names with different keys is refused. A `plugin_admin_token` / `plugin_admin_token_sha256` left there is ignored; `veer token hash`, `veer token reset` and the next deployment write the key under its present name and delete them
- Plugins are installed only on the host. Over TCP, installing, applying, rolling back and uninstalling packages, repositories, trusted publishers and code reloads answer `403`, whatever the configuration and with the API Key too; plugin pages, resources, actions, enabling/disabling, the package history and diagnostics stay available. Root on the host uses `veer plugin install` and the other commands below, through the local socket. `plugins_remote_install_enabled` of earlier versions is retired: it opens nothing, and `veer config check` warns while it is set.
- The deployment script requires the token concerned to have at least 24 characters when it creates a remote listener, changes a loopback listener to a remote one for the first time, or rotates the key explicitly while listening remotely
- When an existing remote deployment is upgraded, a shorter old key stays valid for compatibility and causes a security warning; it is not replaced just because of the upgrade
- `config.json` can store only the SHA-256 of the key: use `api_key_sha256` (64 hexadecimal digits) instead of `api_key`, one of the two only. Clients still send the key itself, and the server computes the SHA-256 of what it receives and compares; the stored hash cannot be used as a key. New installations by `deploy.sh` are written this way, existing ones stay as they are
- `veer token hash` replaces the plaintext key of an existing configuration with its SHA-256 (the key does not change); `veer token reset` creates a new key, stores only its SHA-256 and prints it this one time. Both take effect after the service is restarted, and web sessions signed in with the key have to sign in again

## Authentication and errors

All `/api/*` endpoints as well as `/metrics` and `/debug/pprof/` need a Bearer token or a valid web session; `/api/auth/session`, `/api/auth/login` and `/api/auth/logout` are the exceptions (see [Web sign-in and sessions](#web-sign-in-and-sessions)). `/healthz` and `/readyz` are for probes on the host or by a load balancer and need no Bearer token. Scripts and integrations use just the Bearer token as before, without cookies or a CSRF header.

Failed authentication is limited per client: by address for IPv4 and by /64 prefix for IPv6 (one host usually owns a whole /64). 10 failures are allowed within a window of 1 minute; after that `429 Too Many Requests` is returned, with the seconds left to wait in `Retry-After`. Wrong Bearer keys and failed web sign-ins (system account or API Key) count together. A web sign-in takes one attempt before its credentials are checked and resets the count when it succeeds, so concurrent requests cannot have more than 10 checks either. Sign-ins refused before the check (a malformed body, a sign-in method that is not enabled, an insecure connection, account files that cannot be read) take no attempt; requests without credentials and expired session cookies are not counted, so that a page left open does not lock out its own address. A successful authentication clears the client's failures. The right Bearer key is accepted over the limit too, so that a tool with a wrong key does not lock out the others behind the same address; what protects the key is its length, so replace a short one you chose yourself (`veer token reset`). [Read-only keys](#read-only-keys) are counted apart: wrong ones do not use up these attempts, and one that works clears nothing. With `web_trusted_proxies` configured, requests through a trusted proxy are counted by the client address the proxy reports. Failures are kept for at most 4096 clients; when that is full, the one whose window started earliest is forgotten, so new clients are never refused because of it. `client=` in the log is always the full address.

Example request headers:

```http
Authorization: Bearer your-token-here
Content-Type: application/json
```

Plugin operations (reloading the plugin directory; stage/apply/apply-batch/rollback/uninstall of plugin packages; enabling and disabling plugins; trusted keys, repositories and repository policies; rotating secrets; dead letters) take the same API Key or session as everything else. Requests from earlier clients that still send `X-Veer-Plugin-Admin` work; the header is ignored.

```http
X-Veer-CSRF: <csrf from the sign-in, for writes with the session cookie>
```

Common status codes:

- `200 OK`: success
- `400 Bad Request`: wrong parameters or an invalid body
- `401 Unauthorized`: the token is wrong or missing, or the session is no longer valid (the header `X-Veer-Auth-Reason` gives the reason)
- `403 Forbidden`: a policy of the host refuses the operation (installing plugins over the network, for example); or a session request has no or a wrong `X-Veer-CSRF`, or comes from another origin (`code` is `csrf` / `cross_origin`); or a read-only key asks for something it may not (`code` is `read_only_key`)
- `404 Not Found`: the resource does not exist
- `405 Method Not Allowed`: the method is not supported
- `423 Locked`: a write in read-only mode (`code` is `read_only`), see [Read-only mode](#read-only-mode)
- `429 Too Many Requests`: the client has had too many failed authentications
- `500 Internal Server Error`: an internal error of the server

Most application errors return JSON, for example:

```json
{
  "error": "invalid id"
}
```

Validation errors usually return:

```json
{
  "error": "create[1] out_source_ip: out_source_ip must be a valid IPv4 address",
  "issues": [
    {
      "scope": "create",
      "index": 1,
      "field": "out_source_ip",
      "message": "out_source_ip must be a valid IPv4 address"
    }
  ]
}
```

Common fields in `issues`:

- `scope`: `create` / `update` / `toggle` / `delete` / `persist`
- `index`: the number of the entry in a batch request
- `id`: the id of the object concerned
- `field`: the field with the error
- `message`: the original error message

The length of texts is limited: `remark` to 500 characters, the `tag` of rules, sites and port ranges and the `name` of managed networks to 100 characters. Longer texts are refused with an error in the format above, not cut off. Longer texts that are already stored keep working; they have to be shortened the next time the entry is changed.

Note that:

- `401` and some `405` may still be plain text responses
- The debugging fields of the kernel runtime grow with the versions; parse them by reading the fields you know and ignoring the rest

### Read-only keys

A read-only key is a second kind of Bearer token for whatever only has to look: Prometheus, a dashboard, a script. Every user of the API can have a key of its own, and each is revoked without touching the others or the API Key.

```bash
veer token create prometheus      # prints the key this one time: veer_ro_...
veer token list
veer token revoke prometheus      # by name or by id
curl -H "Authorization: Bearer $VEER_READ_ONLY_KEY" http://127.0.0.1:8080/metrics
```

The panel does the same under "Settings → General & access", and so do the endpoints in [12.6](#126-read-only-keys).

What such a key reads is a fixed list; anything else, any other method and any other spelling of a path gets `403` with `"code": "read_only_key"`. Endpoints of later versions are not readable until they are added to the list:

- `GET /metrics`, `GET /api/auth/session`
- `GET /api/workers`, `/api/rules`, `/api/rules/stats`, `/api/ranges`, `/api/ranges/stats`, `/api/sites`, `/api/sites/stats`, `/api/egress-nats`, `/api/egress-nats/stats`, `/api/stats/current-conns`
- `GET /api/managed-networks`, `/api/managed-networks/runtime-status`, `/api/managed-network-reservations`, `/api/ipv6-assignments`, `/api/devices`
- `GET /api/interfaces`, `/api/host-network`, `/api/egress-targets`, `/api/tags`, `/api/kernel/runtime`, `/api/kernel/memory`, `/api/dataplane/accounting`, `/api/dataplane/latency`
- `GET /api/settings/system`, `/api/settings/certificate`

Not on it, among others: backups and their files, `config.json`, the pages, records, logs, files and packages of plugins, profiling, and the list of read-only keys itself. In `/api/workers` the error texts of plugins (`last_error`) are left empty for these keys, because a plugin may have written anything there.

What is readable still describes the network: interfaces, addresses, MAC addresses and names of devices, rules, the host name, the versions of Veer and of the kernel, the installed plugins with their versions and metrics, the installation directory and the path of the certificate. Give a key only to those who may know that.

- **Stored:** only the SHA-256 of a key, with its name, id (the first 12 hexadecimal digits of that hash) and time, in `auth/read-only-keys.json` in the install directory (owned by root, `0600`). At most 64 keys; names have 1 to 64 characters and are unique without regard to case.
- **Takes effect at once:** a new key works and a revoked one stops within 1 second, without a restart; connections that are kept open are checked at every request.
- **Independent of the API Key:** `veer token reset` changes nothing for read-only keys. They are in no backup, with secrets or without, and a restore neither brings any back nor removes any: after moving to a new host, make new ones.
- **Not a sign-in:** `POST /api/auth/login` refuses such a key with `403`, and it never becomes a session.
- **Failures** have a limit of their own, 10 per minute and client: an unknown or revoked key gets `401` with `X-Veer-Auth-Reason: read_only_key_invalid`, then `429`. They are not counted with wrong API Keys, so that a monitoring system with a revoked key does not lock its address out of the panel. The log line (`auth: unknown or revoked read-only key client=...`) does not match the fail2ban example below for the same reason.
- **With read-only mode on,** keys are neither made nor revoked over the network (`423`); `veer token` on the host still does both. `X-Veer-Read-Only` tells the mode of the host, for these keys as for everyone else.
- **An unusable file** (wrong owner or mode, a link, unknown content) turns every read-only key off, is logged and is never overwritten. Repair it, or delete it to start over.
- Versions before this one do not know these keys: they answer `401` and count the attempts as wrong API Keys.

## Web sign-in and sessions

The WebUI does not store the API Key: signing in hands the credentials to the server and gets a session cookie in return. `web_auth_realms` in `config.json` sets the ways to sign in:

- `token` (API Key): sign in with the API Key; the identity shows as `token`. It works over plain HTTP too, but the log and the sign-in page warn that the key is sent in plaintext.
- `system` (system account): enter an account of the host and its password; the identity shows as `root@system` or `alice@system`. Only accounts with uid 0 (not when `web_root_login: false`) and members of `web_admin_groups` (`sudo` and `wheel` by default) are accepted. The connection must use TLS (`web_tls`), be loopback on the host, or come from `web_trusted_proxies` with the proxy stating that the client uses HTTPS; otherwise `403` with `code: insecure_channel` is returned.

An old configuration without `web_auth_realms` has only `token` enabled and behaves as before.

System accounts are checked by the daemon itself, which reads `/etc/passwd`, `/etc/shadow` and `/etc/group` (the release is a static binary that does not link libpam). yescrypt (`$y$`), sha512-crypt (`$6$`), sha256-crypt (`$5$`), md5-crypt (`$1$`) and bcrypt (`$2a$`, `$2b$`, `$2y$`) are supported; locked accounts (`!`, `*`), empty passwords, and accounts and passwords that have expired according to the shadow fields are always refused. NSS accounts such as LDAP or SSSD, and policies configured in PAM (faillock, second factors, pam_access and so on), have no effect.

### Sessions

- Cookie `veer_session`: HttpOnly, SameSite=Strict, `Path=/`, and Secure under TLS (including HTTPS stated by a trusted proxy); it has no expiry time and is dropped when the browser is closed. Browsers do not separate cookies by port: whatever else is served under the panel's host name, such as a forwarded port or a site, receives this cookie as well and can read with it until the session ends. Give services you do not trust another host name.
- Its content is a ticket signed with `auth/session.key` (in the install directory, 0600, created at the first start), so sessions stay valid across restarts and hot restarts. Deleting that file and restarting ends all sessions.
- A session ends after `web_session_idle_minutes` (30 by default) minutes without user activity, or `web_session_max_hours` (12 by default) hours after signing in. Requests with `X-Veer-Background: 1` (the automatic refresh of the WebUI and of plugin pages) do not count as activity and do not extend the idle time; other requests refresh the cookie at most once per minute.
- Every request is checked again. A session that was signed out is revoked (recorded in the database, so also after a restart, and also when `web_session_max_hours` is raised later). Sessions of a system account end at once when the account is locked, expires, leaves the administrator groups or changes its password, and API Key sessions when the key is rotated. Removing a method from `web_auth_realms` ends the sessions of that method. Sessions of system accounts, too, are valid only on a secure connection.

When a session is no longer valid, endpoints that need authentication return `401` with the reason in `X-Veer-Auth-Reason`: `session_idle`, `session_expired`, `session_revoked`, `session_credentials_changed`, `session_account_refused`, `session_realm_disabled`, `session_insecure_channel` or `session_invalid`. For a read-only key that is unknown or revoked it is `read_only_key_invalid`.

### CSRF

`POST`, `PUT`, `PATCH` and `DELETE` requests with a session cookie must carry `X-Veer-CSRF: <csrf_token>` (returned by the sign-in; it has the same purpose as PVE's `CSRFPreventionToken`), otherwise `403` with `code: csrf` is returned. When the browser sends `Origin`, its host and port must match the `Host` of the request (or `X-Forwarded-Host` behind a trusted proxy); requests whose `Sec-Fetch-Site` is `cross-site` or `same-site` are refused as well (`code: cross_origin`). A reverse proxy should keep `Host` or set `X-Forwarded-Host`. These limits do not apply to Bearer requests.

### `GET /api/auth/session`

No credentials needed. Returns the current identity (if any), the ways to sign in and the state of this connection:

```json
{
  "authenticated": true,
  "identity": { "realm": "system", "user": "root", "name": "root@system", "via": "session" },
  "csrf_token": "q0bY…",
  "session": { "issued_at": "2026-11-20T08:00:00Z", "expires_at": "2026-11-20T20:00:00Z", "idle_timeout_seconds": 1800 },
  "methods": {
    "realms": ["system", "token"],
    "system": { "enabled": true, "available": true, "default_user": "root" },
    "token": { "enabled": true, "available": true }
  },
  "transport": { "secure": true, "loopback": false }
}
```

- `csrf_token` is there only when the request itself carries it in `X-Veer-CSRF`, so the cookie alone does not yield it. Whoever signs in keeps the token of that answer; the WebUI has it in `localStorage`, which belongs to one port.
- When not signed in, `authenticated` is `false` and there is no `identity`, `csrf_token` or `session`; with an invalid cookie, `refused` gives one of the reasons above.
- When `methods.system.available` is `false`, `reason` is `disabled` (not enabled in `web_auth_realms`), `insecure_channel` (HTTPS or access from the host is needed) or `accounts_unreadable` (the account files cannot be read). `default_user` is empty when root may not sign in.
- When called with a Bearer token, `identity.via` is `bearer` and there is no `csrf_token`. With a [read-only key](#read-only-keys) `identity.realm` is `read_only_key` and `read_only` is always `true`.
- When signed in and in [read-only mode](#read-only-mode), there is also `"read_only": true`; it is not returned when not signed in.
- When signed in and this veer is [trimmed](EDITIONS.md), `missing_parts` lists what is missing of `userspace-forward`, `sites`, `managed-networks` and `ipv6-assignments` (the last two together, without managed networks), and the panel hides the pages concerned; when none is missing the field is left out.

### `POST /api/auth/login`

The body must be `application/json`; when a browser sends `Origin`, it must be the panel's own origin.

```json
{ "realm": "system", "username": "root", "password": "…" }
```

```json
{ "realm": "token", "token": "<api_key>" }
```

On success it returns `200`, sets `veer_session`, and has the same body as `GET /api/auth/session`, always with `csrf_token`. Failures:

| Status | `code` | Meaning |
| --- | --- | --- |
| `400` | `bad_request` | The body is invalid or `realm` is unknown |
| `401` | `invalid_credentials` | The user name, password or token is wrong. An account that does not exist, is not an administrator, is locked or has expired gives the same result; the reason is only written to the log |
| `403` | `realm_disabled` | This way to sign in is not enabled in `web_auth_realms` |
| `403` | `read_only_key` | A [read-only key](#read-only-keys) does not sign in to the panel. Not counted as a failure |
| `403` | `insecure_channel` | Signing in with a system account needs TLS, loopback on the host, or HTTPS at a trusted proxy |
| `403` | `cross_origin` | `Origin` does not match the panel |
| `415` | `bad_request` | The body is not JSON |
| `429` | — | Too many failures, see `Retry-After` |
| `503` | `unavailable` | The account files cannot be read, or too many system account sign-ins are being checked at the same time |

### `POST /api/auth/logout`

With the session cookie and `X-Veer-CSRF`. Revokes the current session, clears the cookie and returns `{"ok": true}`. Without a valid session it only clears the cookie. A request from another origin gets `403` with `code: cross_origin` and leaves the cookie alone.

### Logs

Results of sign-ins are written to the service log without passwords or tokens; characters such as spaces and quotes in user names are replaced with `?`:

```text
auth: login accepted client=203.0.113.9 realm=system user=root session=Zk3x9Q2a
auth: login failed client=203.0.113.9 realm=system user=root reason=bad_password
auth: login refused client=203.0.113.9 realm=system user=root reason=insecure_channel (plain HTTP from a remote client)
auth: bearer token rejected client=203.0.113.9
auth: logout client=203.0.113.9 realm=system user=root session=Zk3x9Q2a
```

Example of a fail2ban filter (`client=` comes before the user name, so a user name cannot forge it):

```ini
[Definition]
failregex = auth: (?:login failed|bearer token rejected) client=<HOST>\b
```

When access goes through a proxy of `web_trusted_proxies`, `client=` is the client address the proxy reports; fail2ban then has to ban on the host where the proxy runs.

## Read-only mode

In read-only mode the panel and the API over the network can read but not change anything. Switch it on the host as root:

```bash
veer readonly on              # turn it on
veer readonly off --for 30m   # allow changes for 30 minutes, then read-only again (s/m/h/d, up to 7d)
veer readonly off             # turn it off
veer readonly                 # show the state
```

- Off by default, and the panel and the API then work exactly as before. The state is stored in `read-only.json` in the install directory (owned by root, 0600). The daemon reads it at most once per second, so a change takes effect within 1 second without a restart and survives restarts and upgrades. A file that exists but cannot be used (wrong format, not owned by root, writable for other users) counts as on and is logged.
- While it is on, `GET`/`HEAD`/`OPTIONS` of signed-in requests work as usual; other methods return `423`: `{"error":"Veer is in read-only mode: ...","code":"read_only"}`. Exceptions: `POST /api/auth/login`, `POST /api/auth/logout`, `POST /api/rules/validate` (checks only, writes nothing), `POST /api/settings/backup/export` and `POST`/`DELETE /api/diagnostics/drops` (counts packets, changes nothing). Requests that are not signed in still get `401`, which does not reveal whether the mode is on.
- `/api/*` responses to signed-in requests carry `X-Veer-Read-Only: 1` or `0`, and `GET /api/auth/session` has `read_only`. The panel uses this to show a read-only mark at the bottom left; the errors of write operations come from the server.
- Plugin actions (`POST /api/plugins/<id>/actions/<action>`): `runtime_query` runs as usual; a `runtime_apply` action with `"read_only": "plugin"` in the manifest is passed to the plugin, which decides by `ctx.request.read_only`; other actions return `423`. Creating, changing and deleting plugin resources are writes of the host and return `423`. Plugin pages learn the state through `VeerPluginHost.readOnly`, see [PLUGIN.md](PLUGIN.md#read-only-mode).
- Not affected: `veer` commands on the local API socket, and the daemon's and the plugins' own work (reconnecting, renewing leases, scheduled tasks and so on).
- It protects against a stolen panel session or API token and against mistakes, and suits the habit of allowing changes only when they are needed. Whoever has root on the host can turn it off at any time.

## Local API socket and command line

The daemon listens on `api.sock` in the install directory (a Unix socket, 0600) and offers all the routes of TCP there. It accepts only connections of root (or of the daemon's own user), checked with `SO_PEERCRED`; the identity is that user under `local`. The socket is not restricted by read-only mode, and it is the only way to install plugins: over TCP the routes of packages, repositories, trusted publishers and `/api/plugins/reload` answer `403`. Writes are logged as `local api: <method> <path> by root pid <pid>`. A veer built [without the network API](EDITIONS.md#without-the-network-api) serves the API here only.

The `veer` command calls the API through it (needs root; `--install-dir` and `--socket` set the place, `--json` prints the raw JSON):

```bash
veer rule list                                   # also site, range, egress-nat, network, reservation, ipv6
veer rule add --set in_ip=0.0.0.0 --set in_port=8080 --set out_ip=192.0.2.10 --set out_port=80
veer rule update 3 --set remark=web              # changes only the fields given
veer rule disable 3                              # enable, toggle, delete and show work the same way
veer site add --file site.json                   # or --data '{...}'; - reads standard input
veer network repair                              # network status / reload / persist-bridge ID
veer plugin list                                 # show, enable, disable, logs
veer plugin action dns_core lookup --data '{"name":"example.org"}'
veer plugin records wan_core profiles            # record-set, record-delete
veer plugin install vpn_core-0.24.0.veerpkg      # shows the package and asks; --yes skips the question
veer plugin updates                              # update ID, history ID, rollback ID HISTORY_ID, uninstall ID
veer plugin repos add official --metadata-url https://example.org/metadata/ --targets-url https://example.org/targets/ --root root.json
veer show workers                                # interfaces, runtime, kernel-memory, egress-targets, devices, latency, stats rules ...
veer flows evict --client-ip 192.168.1.0/24
veer drops --seconds 30                          # which packets the kernel drops, and why; --json for scripts
veer api POST /api/rules/toggle?id=3             # any route
```

`--set field=value` takes the value as it is for text fields and parses it as JSON for the others (`true`, `false`, numbers); `veer <command> help` lists the fields of each kind of object with an example, and `--help` after any command only prints its usage. Objects are added enabled, so `add` refuses `enabled=false` (an IPv6 assignment can be added disabled); `update ID --set enabled=false` does the same as `disable ID`. Error messages and status codes come from the server and are the same as in the API. A command that fails exits with a code other than 0; so do `veer rule validate` for rules that are not valid and `veer drops --json` for a watch that failed, after printing the answer.

Plugins are installed, updated, rolled back and removed only here. `veer plugin install` stages the package, shows its signature, its permissions (new ones marked) and dependencies, and applies it after a `y` (or with `--yes`); `--remember-publisher` trusts a publisher seen for the first time for its later updates. `veer plugin reload [ID...]` applies changes in the plugin source directory. Trusted publishers and repository policies have no command of their own: `veer api GET /api/plugin-trust`, `veer api PUT /api/plugin-repository-policies --data '{...}'`.

## Overview of the endpoints

### Sign-in and sessions

- `GET /api/auth/session` (no credentials needed)
- `POST /api/auth/login` (no credentials needed)
- `POST /api/auth/logout` (session + `X-Veer-CSRF`)

### Health

- `GET /healthz`
- `GET /readyz`
- `GET /metrics` (needs a Bearer token)
- `GET /debug/pprof/` (needs a Bearer token)

### Settings

- `GET /api/settings/system`
- `GET /api/settings/config`
- `POST /api/settings/config/check`
- `PUT /api/settings/config`
- `POST /api/settings/restart`
- `GET /api/settings/certificate`
- `GET /api/settings/certificate/download`
- `POST /api/settings/certificate/check`
- `POST /api/settings/certificate/upload`
- `POST /api/settings/certificate/self-signed`
- `GET /api/settings/backup`
- `POST /api/settings/backup/export`
- `GET /api/settings/backup/download/{id}`
- `POST /api/settings/backup/upload?name=`
- `DELETE /api/settings/backup/upload`
- `POST /api/settings/backup/restore`
- `DELETE /api/settings/backup/restore`
- `POST /api/settings/backup/saved/{name}/download`
- `POST /api/settings/backup/saved/{name}/open`
- `DELETE /api/settings/backup/saved/{name}`
- `GET /api/settings/read-only-keys`
- `POST /api/settings/read-only-keys`
- `DELETE /api/settings/read-only-keys/{id}`

### Discovery

- `GET /api/interfaces`
- `GET /api/host-network`
- `GET /api/tags`
- `GET /api/plugins`
- `GET /api/plugin-sdk-contract`
- `POST /api/plugins/reload`
- `GET /api/plugins/<id>/logs`
- `GET /api/plugins/<id>/state`
- `POST|PUT /api/plugins/<id>/state`
- `GET|HEAD /api/plugins/<id>/assets/<path>`
- `GET /api/plugins/<id>/resources/<resource>`
- `GET /api/plugins/<id>/resources/<resource>/<key>`
- `POST /api/plugins/<id>/resources/<resource>`
- `PUT /api/plugins/<id>/resources/<resource>/<key>`
- `DELETE /api/plugins/<id>/resources/<resource>/<key>`
- `POST /api/plugins/<id>/actions/<action>`
- `GET /api/plugins/<id>/files[/<area>]`
- `GET|HEAD|PUT|DELETE /api/plugins/<id>/files/<area>/<name>`
- `GET /api/plugin-admin/status` (policy only)
- `POST /api/plugin-packages/stage`
- `POST /api/plugin-packages/apply`
- `POST /api/plugin-packages/apply-batch`
- `GET /api/plugin-packages/history`
- `GET /api/plugin-packages/provenance`
- `GET /api/plugin-packages/probations`
- `GET /api/plugin-packages/probation-groups`
- `POST /api/plugin-packages/rollback`
- `POST /api/plugin-packages/uninstall`
- `GET /api/plugin-trust`
- `POST|DELETE /api/plugin-trust`
- `GET /api/plugin-secrets`
- `POST /api/plugin-secrets`
- `GET /api/plugin-repositories`
- `POST|DELETE /api/plugin-repositories`
- `GET /api/plugin-repositories/catalog`
- `POST /api/plugin-repositories/refresh`
- `POST /api/plugin-repositories/stage`
- `POST /api/plugin-repositories/plan`
- `GET /api/plugin-repository-policies`
- `PUT|DELETE /api/plugin-repository-policies`
- `GET /api/plugin-repositories/updates`
- `GET /api/plugin-audit`
- `GET /api/plugin-event-dead-letters`
- `POST /api/plugin-event-dead-letters/retry`
- `POST /api/plugin-event-dead-letters/discard`

A veer built [without the plugin host](EDITIONS.md) cannot install plugins: on the local socket `/api/plugins/reload`, `/api/plugin-packages/…`, `/api/plugin-trust` and `/api/plugin-repositories…` return `501` (over TCP `403`, as in every build), and only the four queries `history`, `provenance`, `probations` and `probation-groups` still return empty lists. `runtime.manifest_discovery=false` in `GET /api/plugins` marks such a build.

A veer built [without sites](EDITIONS.md) returns `501` for every `/api/sites…` request, with the body `{"error":"this build of veer has no sites: …"}`; wrong credentials still give `401`. One built [without managed networks](EDITIONS.md#without-managed-networks) does the same for `/api/managed-networks…`, `/api/managed-network-reservations…`, `/api/managed-network-reservation-candidates` and `/api/ipv6-assignments`.

### Rules

- `GET /api/rules`
- `POST /api/rules`
- `PUT /api/rules`
- `DELETE /api/rules?id=<rule_id>`
- `POST /api/rules/toggle?id=<rule_id>`
- `POST /api/rules/enabled?id=<rule_id>&enabled=<true|false>`
- `POST /api/rules/validate`
- `POST /api/rules/batch`

### Sites

- `GET /api/sites`
- `POST /api/sites`
- `PUT /api/sites`
- `DELETE /api/sites?id=<site_id>`
- `POST /api/sites/toggle?id=<site_id>`
- `POST /api/sites/enabled?id=<site_id>&enabled=<true|false>`

### Port ranges

- `GET /api/ranges`
- `POST /api/ranges`
- `PUT /api/ranges`
- `DELETE /api/ranges?id=<range_id>`
- `POST /api/ranges/toggle?id=<range_id>`

### Egress NAT

- `GET /api/egress-nats`
- `POST /api/egress-nats`
- `PUT /api/egress-nats`
- `DELETE /api/egress-nats?id=<egress_nat_id>`
- `POST /api/egress-nats/toggle?id=<egress_nat_id>`

### Managed networks

- `GET /api/managed-networks`
- `POST /api/managed-networks`
- `PUT /api/managed-networks`
- `DELETE /api/managed-networks?id=<managed_network_id>`
- `POST /api/managed-networks/toggle?id=<managed_network_id>`
- `POST /api/managed-networks/persist-bridge?id=<managed_network_id>`
- `POST /api/managed-networks/reload-runtime`
- `POST /api/managed-networks/repair`
- `GET /api/managed-networks/runtime-status`

### Fixed reservations of managed networks

- `GET /api/managed-network-reservations`
- `POST /api/managed-network-reservations`
- `PUT /api/managed-network-reservations`
- `DELETE /api/managed-network-reservations?id=<reservation_id>`
- `GET /api/managed-network-reservation-candidates`

### IPv6 Assignment

- `GET /api/ipv6-assignments`
- `POST /api/ipv6-assignments`
- `PUT /api/ipv6-assignments`
- `DELETE /api/ipv6-assignments?id=<assignment_id>`

### Workers and runtime

- `GET /api/workers`
- `GET /api/kernel/runtime`
- `POST /api/kernel/runtime/dismiss-note`
- `GET /api/kernel/memory`
- `GET /api/diagnostics/drops`
- `POST /api/diagnostics/drops`
- `DELETE /api/diagnostics/drops`

### Dataplane policy

- `GET /api/egress-targets`: exit targets declared by plugins (`egress_target_plans`) with their state (`running`, `down`, `pending`), exit, SNAT address and traffic statistics.
- `GET /api/dataplane/accounting?groups=1,2`: forward/reply packets and bytes of the accounting groups of policies; without `groups` it returns every group that is not zero.
- `GET /api/dataplane/latency`: how long the TCP handshakes of outgoing connections took in the last one to two minutes, by exit (config `tcp_latency`, "How long connections take to open" in [the manual](README.md)): `{"enabled": true, "window_seconds": 97, "interfaces": [{"interface": "ppp0", "samples": 412, "late": 3, "median_us": 23400, "p90_us": 81000}]}`. `samples` counts the connections that opened within a second, `late` those that took longer; `median_us` and `p90_us` are the times in microseconds that half and nine tenths of `samples` stayed within, and are left out while `samples` is 0. An exit without connections is not listed. With the setting off, `enabled` is `false` and the list is empty.
- `POST /api/dataplane/flows/evict`: evicts active flows by `client_ip`, `client_mac`, `rule_id`, `egress_id`, `in_interface` or `in_ifindex` (one index or a list) and returns `{"flows": n}`.

For details see "Policy record ABI v1" and "Evicting active flows" in `docs/PLUGIN.md`.

### Device table

- `GET /api/devices`: the LAN devices the router knows (by MAC), merged from the device table, the neighbour table, DHCPv4 leases and reservations, with counters, speed limits and block state.
- `PUT /api/devices/{device}/policy`: sets the speed limit and the block of a device.
- `DELETE /api/devices/{device}/policy`: clears the speed limit and the block of a device.
- `PUT /api/devices/{mac}/name`: gives a device a name, or takes it back.
- `DELETE /api/devices/{mac}`: deletes the record of an offline device (one without speed limit, block or fixed IP).
- `POST /api/devices/cleanup`: deletes the records of all such offline devices, optionally by the days they have been offline.
- `GET`, `PUT /api/devices/settings`: the number of days for the automatic cleanup of offline devices (30 by default, 0 turns it off).

Speed limits and blocking need `device_table: true` in the configuration; deleting records and the cleanup do not. See section 11 and [DEVICES.md](DEVICES.md).

### Statistics

- `GET /api/rules/stats`
- `GET /api/ranges/stats`
- `GET /api/egress-nats/stats`
- `GET /api/sites/stats`
- `GET /api/stats/current-conns`

## Common objects

### InterfaceInfo

`GET /api/interfaces` returns a simplified list of interfaces:

```json
[
  {
    "name": "eth0",
    "addrs": ["203.0.113.10", "2001:db8::10"],
    "kind": "device"
  },
  {
    "name": "tap100i0",
    "addrs": [],
    "parent": "vmbr0",
    "kind": "tap"
  }
]
```

### HostNetworkResponse

`GET /api/host-network` returns a more complete view of the host's interfaces:

The response also has a read-only `host` object: `name` (host name), `os` and `arch`, and on Linux also `kernel_release` and `uptime_seconds` (seconds since the system booted). Fields that cannot be read are left out; the rules for filtering the interface list are unchanged.

```json
{
  "interfaces": [
    {
      "name": "vmbr0",
      "kind": "bridge",
      "default_ipv4_route": true,
      "default_ipv6_route": true,
      "addresses": [
        {
          "family": "ipv4",
          "ip": "192.168.4.1",
          "cidr": "192.168.4.1/24",
          "prefix_len": 24
        },
        {
          "family": "ipv6",
          "ip": "2402:db8:1::1",
          "cidr": "2402:db8:1::/64",
          "prefix_len": 64
        }
      ]
    }
  ]
}
```

- `default_ipv4_route`: whether this interface carries the IPv4 default route of the main routing table at the moment
- `default_ipv6_route`: whether this interface carries the IPv6 default route of the main routing table at the moment

### PluginCatalog

`GET /api/plugins` returns the result of scanning the runtime plugin directory and the description of the built-in `veer_core`:

```json
{
  "external_plugins_enabled": false,
  "directory": "plugins",
  "runtime": {
    "builtin_pipeline_id": "veer",
    "runtime_version": "1.0.0",
    "tc_pipeline_abi": 2,
    "core_priority": 1000,
    "available_features": ["control.native.v1", "dataplane.tc_pipeline.v2"],
    "feature_status": {
      "dataplane.tc_pipeline.v2": {"available": true}
    },
    "manifest_discovery": true,
    "object_validation": true,
    "protected_assets": true,
    "minimum_sandbox_level": "full",
    "require_signed_packages": true,
    "stability_levels": ["lab", "preview", "stable", "deprecated"],
    "external_dataplane_attach": false,
    "supported_engines": ["tc", "xdp", "control"],
    "supported_hook_modes": ["observe", "rewrite", "redirect", "drop", "control"],
    "tc_pipeline": {
      "program_array_entries": 111,
      "stage_hook_limit": 8,
      "direction_hook_limit": 14,
      "stage_hook_capacity": 32,
      "hook_limit_scope": "interface",
      "directions": ["forward", "reply"],
      "phases": ["around_core", "after_apply"],
      "hook_stages": ["forward", "reply", "pre_forward", "post_lookup", "post_apply", "pre_reply", "post_reply", "post_reply_apply"],
      "attaches": ["ingress", "egress", "both"]
    }
  },
  "hot_reload": {
    "enabled": true,
    "check_interval_ms": 2000,
    "update_available": true,
    "last_check_result": "update_available",
    "applied_fingerprint_short_hash": "16f6d9c9ac2a",
    "detected_fingerprint_short_hash": "b5be6406e572"
  },
  "plugins": [
    {
      "api_version": "v1",
      "id": "veer_core",
      "name": "Veer Core",
      "version": "builtin",
      "kind": "pipeline",
      "stability": "stable",
      "builtin": true,
      "status": "builtin",
      "runtime": {
        "mode": "builtin",
        "attachable": true,
        "attached": true
      },
      "capabilities": ["egress_nat", "kernel_tc", "kernel_xdp"],
      "objects": [
        {"id": "veer-tc", "path": "builtin:veer-tc"},
        {"id": "veer-xdp", "path": "builtin:veer-xdp"}
      ]
    }
  ]
}
```

Fields:

- `enabled`: whether the plugin is switched on. It is always `true` for the built-in `veer_core`; external plugins are discovered only with the global `plugins_enabled=true`, and a discovered external plugin is `true` by default
- `status`: `builtin` / `active` / `disabled` / `error`
- `stability`: the stability level of the plugin; `lab` is only for experiments and examples, `preview` for trials in a controlled environment, `stable` is meant for production, and `deprecated` is not recommended for new deployments. The default when not declared is `lab`
- `runtime`: the runtime state of the plugin; the built-in `veer_core` has `mode=builtin` and is attached. The global default is `plugins_enabled=false`: external plugins are then not scanned, no resource/action/UI/assets/hook/object surface is exposed, no plugin worker is started and no timers are kept. When external plugins are enabled by hand but `plugins_dataplane_enabled=false` stays, they have `mode=registered`; when the plugin dataplane is enabled as well and there are TC `stage=forward/reply` hooks that can be linked in, the mode becomes `mode=dataplane` and `attachments` is returned
- `runtime.isolation`: the worker process that runs the external plugin instances, with `enabled`, `platform`, `process_count`, `pids`, `restart_count`, `rss_bytes` and optionally `restart_backoff_until` and `last_error`. The memory of a shared worker is counted for every plugin in it. The object describes the control plane only and does not mean that the TC/XDP dataplane goes through userspace
- `runtime.core_priority`: the anchor of the built-in `Veer Core` in the ordering, fixed at `1000` at present
- `runtime.features`: the plugin API features this binary implements; it does not mean that the host has the kernel capabilities for them
- `runtime.available_features` / `runtime.feature_status`: the features actually available on this host and the state of each. TC/eBPF is decided by probing the verifier, the map types and clsact/netlink, and raw L2 checks the AF_PACKET privilege; unavailable ones give the reason in `feature_status.<name>.reason`
- `runtime.minimum_sandbox_level`: the lowest isolation level of the host required before control plugins run; `full` by default
- `runtime.require_signed_packages`: whether the package manager refuses all unsigned candidates; `true` by default
- `runtime.stability_levels`: the stability levels this service accepts
- `runtime.external_dataplane_attach`: whether external dataplane plugins are allowed. `false` by default; with `true`, TC hooks with `direction=forward/reply`, XDP ingress hooks on explicit interfaces and native Netfilter hooks arranged by the host are supported. Without an actual TC/XDP hook the hot path of the interfaces stays as it is, and without a Netfilter hook no such object or link is created
- `runtime.tc_pipeline`: the machine-readable contract of the current TC ABI. ABI v2 uses a prog-array with 111 entries. `stage_hook_limit`/`direction_hook_limit` are the limits for one packet on one interface and attach direction (8 per concrete stage, 14 in all per direction), `stage_hook_capacity` is the capacity of each stage for the whole host (32), and `hook_limit_scope` is `interface`
- `runtime.xdp_pipeline`: the contract of the XDP chain before the core. It uses a prog-array with 24 entries; `hook_limit` is the limit per interface (14), `hook_capacity` the capacity of the whole host (32), and only ingress `pre_forward`/pre-core `forward` on explicit interfaces is supported
- `actions[].request_schema_version/request_schema/request_schema_digest`: the contract of an action's request as a Draft 2020-12 JSON Schema; HTTP calls and calls between plugins are checked before the handler runs. The version is `1` by default when no schema is declared
- `actions[].response_schema_version/response_schema/response_schema_digest`: the contract of the value `runtime_query` returns; the result is checked when it leaves the plugin instance. A schema whose digest changes under the same version is refused when the package is staged
- `services[]`: typed services the plugin registers in `control.register.services` of its manifest, each with its own SemVer, the `actions/resources` endpoints visible to a caller that has been granted them, and their full contracts. `plugins.services.list/resolve/call` does not bypass `action_access/resource_access`, and when several providers match one must be chosen explicitly
- `event_subscriptions[].schema_version/schema/schema_digest`: the contract of an event's payload. When the published version does not match or the payload does not fit the schema, the event is not queued and is counted in `runtime.event_bus.rejected`
- `objects`: the eBPF objects the plugin registers in `control.register.ebpf_objects` of its manifest (`ebpf.loadObject()`), or built-in objects; the path of an external object must stay inside the plugin directory, and one object is at most 16 MiB. The fallback and every `variants[]` artifact of `stable` / `preview` external objects must each register their correct `sha256`. The service checks path, size, hash, ELF, program section/type and state maps one by one, not only for the architecture of this host; `lab` may leave out the hash, but the content is still hashed and checked
- `objects[].state_maps`: the contract for private maps in a hot update. `preserve` requires the same name, the same `schema_version` and a compatible kernel map spec, and reuses the old FD; `reset` confirms explicitly that the old state is dropped; `migrate` must name with `migrate_from` a `preserve` map of a lower version in the same object. A migrating version must keep both the old and the new map, and the new dataplane falls back to reading the old one and writes both; the control script runs `ebpf.mapScan/mapTransaction` in batches through `onEBPFStateMigrate(ctx)` and returns `{done,cursor,processed}`. When any batch or the reconcile commit fails, the migration stays pending and the candidate update is rolled back. The features are `ebpf.map_state.v1` and `ebpf.map_migration.v1`
- `control.library.<triple>.sha256`: the integrity value of a native plugin library; when declared it must match the library file of that target. When it is left out, the service computes the digest while making the applied snapshot and checks it again before loading. `control.resolved_sha256` combines the digests of the manifest and the libraries, for auditing
- `ui.sha256`: the integrity value of the UI entry registered by `control.register.ui` (`ui.register()`) of the manifest. `stable` / `preview` plugins that register `ui.entry` must provide it and it must match the content of the entry file; `lab` may leave it out, but the service still computes it and returns `ui.resolved_sha256` for auditing
- `asset_base_path`: the path of the static assets, made when the plugin registers `ui.static_dir`; needs a Bearer token
- `ui.page` / `ui.page_title`: the optional id and title of the plugin's page in the WebUI, registered with `ui.register({page, page_title})`; the frontend creates the page and loads `ui.entry` inside it
- `hooks`: dataplane hooks registered by `control.register.hooks`/`pipeline_attach` (`hooks.attach()`/`pipeline.attach()`) of the manifest. With the external dataplane enabled, logical hooks of `engine=tc` with `stage=forward/reply`, and hooks with an explicit concrete stage, are loaded into `tc_prog_chain_v4`. `priority < runtime.core_priority` goes into the chain before the core and `priority > runtime.core_priority` into the one after it; a priority equal to the core's is refused; `pipeline.attach({phase:"after_apply"})` maps to `post_apply/post_reply_apply`. After it has run, a plugin program must tail-call to the built-in continue slot of its stage, unless it explicitly returns the final TC action. `engine=xdp` accepts only ingress `pre_forward`/pre-core hooks on explicit interfaces, at most 14 per interface and 32 on the whole host, and uses a separate dispatcher with two banks and the shared `xdp_prog_chain`; after the plugin calls the XDP continue slot the next hook runs, and `XDP_PASS` at the end of the chain goes on into TC. When the interface already has an XDP program the attach is refused; neither a third-party program nor the existing Veer XDP core is replaced. `engine=netfilter` declares a native Netfilter placement with `family/hook/phase/namespace`, and the host holds the `bpf_link`; `family=inet` expands to one link for IPv4 and one for IPv6; which interfaces it concerns is decided by the plugin's program and its private ifindex map, so `interfaces` and the TC `stage/attach` are not accepted
- `hooks[].interfaces`: an optional list of real Linux interface names. When it is empty or left out, the plugin runs only with the `veer` attachments that forward/egress rules cause anyway; when it is given, the TC runtime attaches the pipeline to these interfaces even without forwarding rules. Without rules the built-in forward/reply core is disabled and the pipeline runs as a pure fast chain of plugins; hooks after the core still run but get `tc_plugin_ctx_v4/tc_plugin_ctx_v6` cleared for the current address family, without a matching rule or flow. Interfaces are never attached all at once; an interface that does not exist puts the plugin into error for this round. Programs are ordered in one global chain, but at runtime a stage mask is made per ifindex and attach direction, so a hook that declares `interfaces` runs only on those
- `runtime.attachments[].priority`: the ordering priority of a hook the plugin registered. For a TC attachment `stage` is one of `pre_forward/post_lookup/post_apply/pre_reply/post_reply/post_reply_apply` and `chain_slot` is the slot actually written in `tc_prog_chain_v4`; a Netfilter attachment describes its native link with `family/netfilter_hook/phase/namespace` and `filter_handle=bpf_link:priority=...`; `xdp_mode` of an XDP attachment is how it actually runs on that interface: the dispatcher's `driver` or `generic` mode, or `tc` (the hook's `tc_fallback` program runs before the core on an interface without native XDP); the `tc_egress` program of an XDP hook is reported as a separate attachment with `attach: "egress"` and `xdp_mode: "tc"`
- `hooks[].before/hooks[].after`: ordering constraints by fully qualified `plugin_id/hook_id` within one concrete stage. At reconcile the runtime detects missing targets, references to another stage and cycles, and shows the final order in `runtime.attachments[].order/chain_slot`; this adds no cost per packet
- `hooks[].packet_metadata[]`: optional bindings of the TC packet metadata ABI v1, with the fields `slot` (`0..15`, local to the object), `namespace` (`owner_plugin/name`), `schema_version`, `max_bytes` (at most 64) and `access=read|read_write`. Only the owner of the namespace may write, and all readers and writers must declare the same schema and length. The host arranges at most 32 namespaces and prevents stale reads across packets with a per-CPU generation for both address families. The resolved bindings also appear in `runtime.attachments[].packet_metadata`
- `hooks[].flow_cache`: optional, can only be `new_flows`. A TC `pre_forward` hook that declares it sees only packets the flow cache did not take, and no longer turns the cache off for the ingress interface; it cannot be combined with the `accounting` policy or `packet_metadata`, see "Hooks that only see new connections" in [PLUGIN.md](PLUGIN.md). The declaration also appears in `runtime.attachments[].flow_cache`; without it the field is left out in both places
- A plugin after the core that wants to read the context of the matching rule must declare both shared per-CPU array maps `tc_plugin_ctx_v4` and `tc_plugin_ctx_v6` in its object; the service replaces them with the built-in stable maps and lets the plugin read only the context of the packet's address family
- Current limits: on one interface and attach direction, at most 8 external hooks per concrete stage, at most 14 for the three forward stages together and also 14 for the three reply stages together, to stay clear of the kernel's limit on the depth of tail calls; at most 32 per stage on the whole host. Going over a limit refuses only the plugin that does not fit, and plugins already running are kept first
- `forward_rule_plans`: a resource name with a fixed meaning. When an active `lab` / `preview` / `stable` plugin declares it and writes enabled plans, the control plane compiles them into synthetic forward rules with the fields of an ordinary `Rule`. They take part in the effective view of `/api/rules`, the metadata of rule statistics, the distribution to workers and the planning of TC/XDP kernel candidates, but are not written to the real `rules` table. Supported fields are `in_interface/in_ip/in_port/out_interface/out_ip/out_source_ip/out_port/protocol/remark/tag/enabled/transparent/engine_preference`; validation, port conflict detection and the checks of interface and source IP are the same as for rules made by hand. Explicit core rules, sites and port ranges come first, and a plugin plan whose listener conflicts with them is skipped. Plugin forward rules use positive synthetic rule ids of the current distribution, to fit the kernel maps; the id is part of the runtime view and plugins should not store references to it.
- `egress_nat_plans`: a resource name with a fixed meaning. When an active `lab` / `preview` / `stable` plugin declares it and writes enabled plans, the control plane compiles them into synthetic egress NAT runtime items with negative ids. They take part in workers, statistics metadata, kernel retries and the partial reload of managed networks, but are not written to the real `egress_nats` table. Explicit core egress NAT and the automatic NAT of managed networks come first, and a plugin plan with an overlapping scope/protocol is skipped. `deprecated` plugins do not influence core forwarding. `redirect_mode=prepared_l2` is an explicit advanced mode, only for a TC veth handoff whose peer can be resolved in the host namespace; XDP, an ordinary physical exit and a veth whose peer is in a netns refuse it. When `redirect_mode` is not set and the exit is an Ethernet device without ARP, the TC path sends as with `prepared_l2`, using the exit's own MAC (see 5.2)
- `dhcpv4_plans`: a resource name with a fixed meaning. When an active plugin writes an enabled plan, the control plane compiles it into a synthetic DHCPv4 listener of a managed network with a negative id, which uses the existing DHCP Discover/Offer/Request/Ack service but only serves a LAN bridge that already exists: it does not create the bridge, manage the gateway address or create egress NAT. Supported fields are `bridge/ipv4_cidr/gateway/pool_start/pool_end/dns_servers/reservations/remark/enabled`; `dns_servers` accepts only IPv4 addresses, at most 8 after removing duplicates, sent as DHCPv4 option 6. Each item of `reservations` has `mac_address/ipv4_address/remark`; MAC and IP must be unique within a plan, and the address must be in the subnet and must not be the gateway, network or broadcast address. Explicit managed networks come first; when a bridge is already served by one or by another plugin's plan, later plans are skipped
- `ipv6_assignment_plans`: a resource name with a fixed meaning. When an active plugin writes an enabled plan, the control plane compiles it into a synthetic IPv6 assignment with a negative id, which uses the existing IPv6 routing, gateway address, RA and DHCPv6 runtime but is not written to the real `ipv6_assignments` table. Supported fields are `parent_interface/target_interface/parent_prefix/assigned_prefix/assigned_prefix_length/subnet_index/upstream_routed/configure_gateway/reject_unassigned/dns_servers/remark/enabled`; `assigned_prefix` can be given directly, or the subnet chosen with `parent_prefix`, `assigned_prefix_length` and `subnet_index`. `dns_servers` accepts only global IPv6 unicast addresses that can be handed out, at most 8 after removing duplicates, sent in RA RDNSS and DHCPv6 Recursive DNS. Explicit IPv6 assignments come first; when the prefix overlaps an existing assignment or a plugin plan compiled earlier, the later plan is skipped

Data endpoints of the plugin control plane:

- `POST /api/plugins/reload` (local socket only, `veer plugin reload [ID...]`): applies the current candidate version of the plugin source directory by hand. The service watches the source directory and checks the fingerprint of its content within about 2 seconds of a change (every 2 seconds when it cannot watch the directory). A change only marks an update as waiting in `hot_reload.update_available` of `GET /api/plugins`; it never loads candidate plugin libraries or changes the dataplane by itself. Applying first copies a stable snapshot and checks the manifest, the plugin library, the UI and the eBPF objects, then runs reconcile and the dataplane distribution; on failure it returns `5xx` and keeps the snapshot applied before. `hot_reload.applied_fingerprint*` and `detected_fingerprint*` are the running version and the candidate in the source directory; when they differ, an update is waiting. Ordinary files are hashed by content with a bounded SHA256; very large files count only with metadata such as path, size and mtime
- `GET /api/plugins/<id>/state`: reads the stored enabled state of an external plugin and its view in the current catalog. The built-in `veer_core` does not support this endpoint
- `POST|PUT /api/plugins/<id>/state`: sets the enabled state of an external plugin; both methods mean the same. The body is `{"enabled":true}` or `{"enabled":false}`. Disabling unloads the plugin's runtime surface while running, stops its instance and timers, removes its TC pipeline hooks, and stops the synthetic runtimes of its `forward_rule_plans`, `egress_nat_plans`, `dhcpv4_plans` and `ipv6_assignment_plans`; the plugin's own resource records are kept and used again once it is enabled
- `GET|HEAD /api/plugins/<id>/assets/<path>`: reads the static assets an enabled plugin registered; both methods need only the ordinary Bearer token
- `GET /api/plugins/<id>/resources/<resource>`: lists the records of a resource the plugin registered with `list` allowed, and returns the `runtime_status` of that resource. Supports the query parameters `limit` and `offset`, with `limit=1000` by default and `limit=5000` at most; the response has `total/limit/offset/has_more`
- `GET /api/plugins/<id>/resources/<resource>/<key>`: reads one record the plugin registered with `get` allowed
- `POST /api/plugins/<id>/resources/<resource>`: creates a record the plugin registered with `create` allowed; the body is `{"key":"optional","data":{...},"enabled":true}`, and the service makes the `key` when it is not given. A successful response has the record itself and the `runtime_status` of the resource
- `PUT /api/plugins/<id>/resources/<resource>/<key>`: changes a record the plugin registered with `update` allowed. A successful response has the record itself and the `runtime_status` of the resource. Resource data is stored as canonical JSON, so the order of fields is not a change. When the resource registered `secret_fields`, secret fields that are missing in the update or have the value `__redacted__` keep their old value, and only an explicit empty string clears them. When the meaning of `data/enabled` does not change and the current runtime status is not `error`, the request is a no-op: it neither raises the revision nor runs the runtime apply again; when the current runtime status is `error`, the same payload tries the runtime apply again
- `DELETE /api/plugins/<id>/resources/<resource>/<key>`: deletes a record the plugin registered with `delete` allowed. A successful response has `status=deleted` and the `runtime_status` of the resource
- `control_methods`: an optional field of a resource that only affects the permission check of `resources.*` in the plugin's own control plane; the resource API of HTTP/UI and `plugins.resources.*` of other plugins look only at the `methods` of the target resource. Without `control_methods`, `methods` applies. A production plugin can use it to make derived resources such as `status` or `egress_nat_plans` read-only for the outside and for other plugins, while its own control code maintains them.
- `POST /api/plugins/<id>/actions/<action>`: runs an action the plugin registered; the body is `{"payload":{...}}`. The request is checked against the action's `request_schema` first; an action with `runtime_update=runtime_query` puts the JSON value returned by the `onAction` handler, checked against `response_schema`, into `result` of the response, writes no action runtime status and does not cause the core to distribute again
- Plugin file areas (`control.files`, feature `control.files.v1`): file areas a plugin declares in its manifest. The data is streamed as the raw body, without JSON or Base64 encoding, and does not go into SQLite. Names match `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
  - `GET /api/plugins/<id>/files`: lists all areas, with the response `{plugin_id, bytes, limit_bytes, areas}`; each area has `area/description/max_bytes/max_files/extensions/verified/ui/bytes/files`, and a file is `{area, name, bytes, sha256, updated_at}`
  - `GET /api/plugins/<id>/files/<area>`: lists one area only
  - `GET|HEAD /api/plugins/<id>/files/<area>/<name>`: downloads a file with `Content-Type: application/octet-stream`; the headers `X-Veer-File-Sha256` and `ETag` have the digest of the content
  - `PUT /api/plugins/<id>/files/<area>/<name>`: the body is the content of the file, which is written as a stream while its SHA-256 is computed; with `X-Veer-File-Sha256` the host compares it. When the area declares a `verify_action`, the plugin checks the file before it is committed; a refusal returns `422 {"error": "<the plugin's reason>", "code": "plugin_file_rejected"}` and the old file stays as it was. On success the file's information is returned. Going over the size of the area returns `413`, a full number of files `409`, going over the quota `plugins_resource_limits.plugin_file_mb`/`global_file_mb` `507`, and too many uploads at once `429`
  - `DELETE /api/plugins/<id>/files/<area>/<name>`: the plugin checks this too before anything is deleted (it can refuse to delete a file in use); returns `{"deleted": true}` on success
  - Writes and deletions are recorded in the plugin audit log (`file.put`/`file.delete`) and return `423` in read-only mode. Plugin pages use these endpoints through `VeerPluginHost.files`; the `ui` of the area decides which methods they can use
- The resource, action and file area endpoints above need only the ordinary Bearer token, and the `methods` of the target resource or the registered surface of the action decide whether a call is allowed; like every route, they take the API Key or a session
- `GET /api/plugins/<id>/logs?level=<level>&limit=<n>&before_id=<id>`: reads the plugin's stored structured logs, newest first. `level` can be `debug/info/warn/error` and `limit` `1..500`; `before_id` is a positive cursor: use the `sequence` of the last item of a page to read earlier records. In a deployment with working persistence, `state.entries` of the response is the number of records kept, `state.dropped` the number dropped by the runtime rate limit and `state.persistence_dropped` the number dropped by the asynchronous write queue. Log fields are redacted recursively and written to SQLite in asynchronous batches, so records that were committed can still be queried after the service restarts

Endpoints for plugin packages and operations:

- `GET /api/plugin-admin/status`: returns `exec_enabled` (always `true`) and `remote_install_enabled` (always `false`): plugins are installed on the host only. The `configured` and `authorized` of earlier versions are gone with the plugin administrator token
- The following fixed operations routes accept only the `POST` method listed: `/api/plugins/reload`, `/api/plugin-packages/stage|apply|apply-batch|rollback|uninstall`, `/api/plugin-repositories/refresh|stage|plan`, and `/api/plugin-event-dead-letters/retry|discard`
- The other routes mix reads and writes: `POST|DELETE /api/plugin-trust`, `POST|DELETE /api/plugin-repositories`, `PUT|DELETE /api/plugin-repository-policies`, `POST /api/plugin-secrets` and `POST|PUT /api/plugins/<id>/state`; reads and writes take the same API Key or session
- The history/provenance/probation of packages, the catalog/updates of repositories, the audit, the list of dead letters and plugin logs also need only the ordinary Bearer token

- `POST /api/plugin-packages/stage`: uploads a single-file `.veerpkg` made by `veer plugin sign`, or an unsigned `.tar.gz`, and runs the preflight: bounded unpacking, manifest/control/UI/objects, compatibility, dependencies, signature and the difference in permissions. The body is the raw bytes of the package, not JSON; the payload is at most 32 MiB, and a `.veerpkg` may contain only the fixed members `package.tar.gz` and `signature.json`. The server checks the payload's SHA256, the Ed25519 signature, the signer ID and the public key from inside the container; the external headers `X-Veer-Plugin-Signer`, `X-Veer-Plugin-Public-Key` and `X-Veer-Plugin-Signature` are refused. A publisher that is unknown, revoked or outside its granted scope does not stop the preflight, but applying then needs an explicit approval. On success it returns a one-time `stage.id`, the candidate version, `signed/trusted/publisher_status`, the publisher's fingerprint, the summary of permissions, added permissions, dependencies/conflicts and the runtime surface; a stage expires after 24 hours, and the preflight itself does not replace a running plugin. For a joint upgrade pass `?defer_relationships=true`: the package, signature, permissions, registered surface and host compatibility are still checked, but the final decision on dependencies/conflicts is left to the batch apply
- `POST /api/plugin-packages/apply`: applies a staged candidate; the body is `{"stage_id":"...","approved_privilege_digest":"...","approve_unsigned":false,"approve_publisher":false,"remember_publisher":false}`. Under a development policy that allows unsigned packages, an unsigned candidate needs `approve_unsigned=true`; a valid signature whose publisher is unknown, revoked or outside its granted scope needs `approve_publisher=true`. `remember_publisher=true` is only for a publisher seen for the first time with a valid signature; the same installation then creates the smallest trust scope from the current plugin ID, permissions, execution tier and stability, and the new record is removed if applying fails. When there are added permissions, the `privilege_digest` of this stage must be sent back unchanged. The service checks the source version, the candidate's fingerprint, the signature and the permission surface again, so that nothing can be replaced after the stage
- `POST /api/plugin-packages/apply-batch`: applies 1 to 16 candidates atomically; the body is `{"stages":[<apply request>,...]}`. The service refuses duplicate plugins, resolves version dependencies, conflicts, cycles and host compatibility of the final catalog as a whole, and then switches all directories through a persistent batch journal; the whole batch runs one runtime reconcile and one worker distribution. When the runtime, a resource migration or the switch of any directory fails, all old versions of the batch are restored; recovery after a restart rolls the whole batch back or finishes the commit, depending on the phase in the journal. A stage with `defer_relationships` cannot be applied with the single `/apply`
- `GET /api/plugin-packages/history?plugin_id=<id>`: reads up to 10 entries of a plugin's local package history, for auditing and rollback
- `GET /api/plugin-packages/provenance?plugin_id=<id>`: reads the origin, repository target, channel, TUF metadata version and archive SHA256 of the installed package. `status` is one of `trusted/revoked/target_unavailable/repository_unavailable/metadata_unavailable`; it is used to block later replacements and to warn, and never uninstalls a running plugin
- `GET /api/plugin-packages/probations?plugin_id=<id>`: reads the probation state of candidate versions. `pending=true` means that the plugin has not actually been enabled yet; once it runs, an observation period of 10 minutes begins. When a single candidate crashes the isolated host repeatedly or trips the breaker with timeouts, OOM or protocol violations, it is rolled back to `previous_history_id`; a first installation without history is only disabled, with its configuration kept. Batch candidates have the same `group_id`: when any member has an internal fatal fault, updated members are restored as a group from the verified history and newly installed members are removed from the catalog atomically; when the restoration fails, the whole candidate group is restored and tried again with a backoff of 1/2/4/8 minutes. Ordinary line, authentication and interface errors do not cause an automatic rollback
- `GET /api/plugin-packages/probation-groups?group_id=<id>&plugin_id=<id>`: reads the probation group of batch candidates with all its members, the number of group restorations and the latest failure. Until the group has passed or been restored, its members cannot be installed, rolled back or uninstalled one by one, so that the basis for restoring the whole group is not overwritten
- `POST /api/plugin-packages/rollback`: prepares a rollback to a historical version; the body is `{"plugin_id":"...","history_id":"..."}`. On success it returns a new stage; the caller still has to confirm the permissions and apply it through `/api/plugin-packages/apply`
- `POST /api/plugin-packages/uninstall`: uninstalls a plugin; the body is `{"plugin_id":"...","force":false,"purge_data":false}`. The plugin's records and history are kept by default; `purge_data=true` deletes its resources, state and secrets; when other plugins require it, `force=true` is needed explicitly
- `GET /api/plugin-trust`: lists the Ed25519 public keys of publishers, their `active/revoked` state and optional `scope`. Trust serves to recognize later packages and to spare the repeated confirmation of an unknown publisher; it is not a precondition for installing. `POST /api/plugin-trust` adds or atomically rotates a key with `{"name":"...","public_key":"base64-or-hex","replaces":"optional-old-key-id","scope":{"plugin_ids":["vendor_*"],"permissions":["plugin.register","ui"],"permissions_restricted":true,"execution_tiers":["control"],"stabilities":["stable","preview"]}}`. An empty scope field means no limit in that dimension, `permissions_restricted=true` can turn an empty permission list into an explicit limit to no permissions, and leaving out `scope` entirely means a global publisher. A rotation without `scope` inherits the old scope, and an explicit one may only keep or narrow it. `DELETE /api/plugin-trust` revokes with `{"id":"..."}`. Revoked records are not physically deleted; later signatures show `publisher_status=revoked` and need an explicit approval for that installation, and existing plugins are not uninstalled
- `GET /api/plugin-audit?plugin_id=<id>&limit=<n>&before_id=<id>`: reads the stored plugin audit records, newest first. `limit` is `1..500`; use the `id` of the last item of a page as `before_id` to go back
- `GET /api/plugin-event-dead-letters?plugin_id=<optional>&limit=<n>&before_id=<id>`: reads the dead letters of durable events across plugins, newest first. An empty `plugin_id` returns all plugins, `limit` is `1..500`, and the numeric `id` of the last item of a page is the `before_id` for going back; the items have the original `delivery_id/topic/payload`, the subscription, the source, the number of attempts and the latest error
- `POST /api/plugin-event-dead-letters/retry`: puts a dead letter back to pending; the body is `{"plugin_id":"...","delivery_id":"..."}`. It uses the original delivery and payload again without publishing the event anew, and is recorded in the audit log
- `POST /api/plugin-event-dead-letters/discard`: deletes a dead letter for good; the body is the same as for retry. It is recorded in the audit log; only a delivery that is still dead can be deleted, never a pending one
- `GET /api/plugin-secrets`: reads whether the AEAD keyring for secrets is available and persistent, the ID of the active key and the number of keys, without any key material; `POST /api/plugin-secrets` makes a new active key while running and encrypts all declared secret fields again. The rotation is refused while a resource migration is unfinished
- `GET /api/plugin-repositories`: lists the TUF repositories whose initial root has been pinned; `POST` adds one with `{"id":"...","name":"...","metadata_url":"https://.../metadata/","targets_url":"https://.../targets/","channel":"stable","root":{...}}`; `DELETE` removes one with `{"id":"..."}`. The URLs must be HTTPS, and `root` is the original TUF root JSON object
- `GET /api/plugin-repositories/catalog?repository_id=<id>`: reads the catalog verified and cached last; `POST /api/plugin-repositories/refresh` with `{"repository_id":"..."}` runs the complete TUF root/timestamp/snapshot/targets update
- `POST /api/plugin-repositories/stage`: creates a single stage from a verified target with `{"repository_id":"...","plugin_id":"...","version":"optional","defer_relationships":false}`
- `POST /api/plugin-repositories/plan`: with `{"repository_id":"...","plugin_id":"...","version":"optional"}` it solves the complete closure of required dependencies with backtracking and creates up to 16 stages. Installed versions that meet all constraints are listed in `reused`; the permission digests of the returned stages still have to be given to `/api/plugin-packages/apply-batch` for an atomic apply
- `GET /api/plugin-repository-policies`: lists the repository policy of each plugin; `PUT` creates or replaces one with `{"plugin_id":"...","repository_id":"...","channel":"stable","pinned_version":"optional-exact-semver","hold":false}`, and `DELETE` clears one with `{"plugin_id":"..."}`. pin and hold constrain the root plugin and the dependency solver alike. A repository that a policy refers to cannot be deleted
- `GET /api/plugin-repositories/updates`: returns, from the verified cached catalog, `current_version/available_version/status/policy/provenance` and `execution_tier` of the installed plugins. `status` is one of `current/update_available/held/pinned/revoked/unavailable/metadata_unavailable`; the endpoint does not use the network, download or apply anything
- With `plugins_enabled=true` the host refreshes all TUF repositories every `plugins_repository_refresh_minutes` minutes in a separate background loop, 360 by default, with a range of 15 to 10080. A refresh updates only the metadata, catalog and revocation state and creates no stage; with plugins off there is no refresh
- The global number and disk quota of package management are set by `plugins_max_installed`, `plugins_max_staged` and `plugins_storage_limit_mb` in the host's configuration. Before a limit is exceeded, the oldest history that no probation refers to is cleaned up; when that is not enough, the write endpoints return a conflict or parameter error, and running plugins are not affected

Resources and actions must be registered by the plugin first. Resource data is stored in SQLite as canonical JSON, `max_record_bytes` counts the stored canonical size, and `secret_fields` are redacted when the API returns them and support the form semantics of "keep the redacted old value" in HTTP updates. `runtime_update=manual` only marks the resource as pending, `plugin_reconcile` has the plugin runtime compute again, and `runtime_apply` calls the runtime update interface implemented by the host's dataplane. An action can also declare `runtime_query`, for transient results that write no action runtime status, with a returned JSON of at most 64 KiB; it does not restrict the plugin's permissions, so the plugin itself has to make sure that a query action has no side effects. A failed runtime update writes `runtime_status.status=error` and `last_error`, and the plugin UI never gets the web token itself. The write endpoints of resources commit to SQLite first; when the runtime apply that follows fails, the response is `5xx` with the stored record, `error`, `runtime_error` and `runtime_status`. Callers should treat this as "the configuration is saved but not in effect" and not blindly repeat a create, which would end in a key conflict. A failed action likewise returns `5xx`, `error`, `runtime_error` and `runtime_status`, so that the plugin UI can show the failure.

The plugin control plane can access only the plugin's own resources by default. Each plugin has one instance in the worker process, whose state is kept between handlers such as `onReconcile/onResourceApply/onAction/onTimer`; the main control events of one plugin run one after another, so KV, netlink and the runtime status are never changed concurrently. `onEBPFStateMigrate` runs in the main instance in the same order, but in a separate `dataplane_migration` phase that allows only `ebpf.map_read/map_write` of this plugin, logs and read-only host information. With `control.permissions=["worker"]` declared, `worker.dispatch(name, handler, payload)` hands a long task to another instance of this plugin asynchronously; it runs in the control plane only and never enters the hot TC/XDP packet path. Native plugins must not use the synchronous `worker.call`: it ends in a timeout. With `control.permissions=["resource"]` declared, `resources.set(resourceID, key, data, enabled, apply)` and `resources.delete(resourceID, key, apply)` write and delete resources this plugin registered; access to its own resources is checked against `control_methods` (or `methods` when not declared), a write or deletion updates the `runtime_status` of the resource, and `apply=true` applies at once according to the resource's `runtime_update`. With `control.permissions=["plugin.resource"]` declared, the target plugins, resources and methods that may be accessed must also be listed in `control.resource_access`; then `plugins.resources.get(pluginID, resourceID, key)`, `plugins.resources.list(pluginID, resourceID, options)`, `plugins.resources.set(pluginID, resourceID, key, data, enabled, apply)` and `plugins.resources.delete(pluginID, resourceID, key, apply)` read, write and delete resources other plugins registered. Access across plugins is still checked against the target resource's public `methods`, `max_records` and `max_record_bytes`, and the target's `control_methods` gives no additional write permission. The `options` of `resources.list(resourceID, options)`, `plugins.resources.list(..., options)` and `kv.list(options)` support `{limit, offset}`, with `limit=1000` by default and `limit=5000` at most; read page by page to process many records. The records returned by `get/list` have the same structure as those of the plugin's own `resources.get/list`, and the target resource must allow the operation in `methods`; the values returned by `get/list/set` across plugins are redacted by the target resource's `secret_fields`, so the caller never gets the target plugin's secrets. `set` is an upsert, so both the caller's allow list and the target resource's `methods` must allow `create` and `update`; `delete` needs `delete` in the target's `methods`. On top of these lists, `plugins.services.list/resolve/call` offers versioned service discovery and action calls and returns only endpoints that are granted; service discovery itself creates no new permission. With `apply=true` the target resource's `runtime_update` is used with the same process as in the HTTP API and the target's `runtime_status` is updated; a runtime failure writes `runtime_status.status=error` and `last_error` of the target resource. With `apply=false`, a set with the same `data/enabled` and a delete of a missing key are no-ops that raise neither the record revision nor the runtime status. Calls without the permission or the entry in the allow list are refused. With `crypto` declared, `crypto.md5()`, `crypto.randomBytes()` and `crypto.sha256File(relativePath)` can be used; `sha256File` reads only files in the plugin's directory and suits plugins that check the files they ship. With `blob` declared, a private, atomic store for binary objects is available, with quotas and included in backup/restore; it is not shared across plugins and does not replace the encrypted secrets. With `net.admin` declared, `net.link.ensureVeth/ensureBridge/setMaster/clearMaster/delete/setUp/setMTU/getOffloads/setOffloads`, `net.addr.replace/delete`, `net.route.replace/delete`, `net.neigh.list` and `net.bridge.fdb.list` manage or read controlled Linux network state; the last two need `neigh.read` and `bridge.fdb.read` and return only bounded snapshots of explicit interfaces. With `net.namespace/net.tuntap` declared, named namespaces and TUN/TAP can be managed through the main process, without getting `setns`, `/dev/net/tun` or an FD. Platforms other than Linux return an unsupported error. Each plugin keeps at most 64 named timers and 16 named workers; beyond that the timer updates of this batch or the start of the worker are refused.

The event API uses the `event` permission; a subscription also needs `worker`. The topics a plugin publishes itself are fixed to `plugin.<own plugin ID>.*`. Subscribing to another plugin also needs `plugin.event` and `control.event_access=[{"plugin":"source","topic_prefixes":["plugin.source.topic"]}]`; the runtime checks both the source plugin and the topic prefix. `events.publish()` returns `{matched,enqueued,persisted,deferred,dropped,rejected}`; deliveries run asynchronously, and `enqueued/persisted` does not mean that the handler has finished. A subscription is `volatile`, inside the process, by default; when its queue is full, `resource.changed` keeps the last change of every record (see [PLUGIN.md](PLUGIN.md#events-and-cooperation-between-plugins)) and other events are dropped; with `delivery="durable"` events are written to SQLite first, failures back off exponentially from `retry_delay_ms`, and after `max_attempts` the delivery becomes a dead letter. A plugin can manage only its own dead letters and cannot discard pending ones; the administrator endpoints can query, retry and discard (with a confirmation) across plugins and record it in the audit. System events include `net.link`, `net.addr`, `net.neigh`, `net.route`, `resource.changed` and `plugin.lifecycle`. Network events are filtered by `net.admin + net_access(link.read)`; a multipath route needs all interfaces concerned to be granted.

`net.admin`, `net.l2`, `net.tcp`, `net.udp`, `net.icmp`, `net.http`, `net.dns` and `net.tuntap` are permissions in two parts. When one is declared, the manifest must also provide `control.net_access`, whose entries have `interfaces` and `operations`. `interfaces` supports exact interface names or `*` patterns, and `operations` allows only `addr.write`, `bridge.fdb.read`, `dns`, `http`, `icmp`, `l2`, `link.create`, `link.delete`, `link.master`, `link.offload`, `link.read`, `link.state`, `neigh.read`, `neigh.write`, `qdisc.read`, `qdisc.write`, `route.write`, `rule.write`, `tcp`, `tuntap` and `udp`. The operations `http/dns/icmp/l2/tcp/udp/tuntap` need the permission of the same name, and the others need `net.admin`. `net.namespace` and `net.tuntap` also need `control.namespace_access`; an empty namespace is normalized to `host`, and a named one has at most 63 bytes. Interface names passed to the host API at runtime are checked too: at most 15 bytes, without `/`, `\` or whitespace. Both `net.neigh.list()` and `net.bridge.fdb.list()` need an explicit interface name, return 1024 entries by default and 4096 at most, and mark a cut with `truncated`; the former takes `family=all/ipv4/ipv6`. `net.link.list()` is filtered to the interfaces for which the plugin has `link.read`, so that listing interfaces cannot be used to get around the allow list. `net.link.getOffloads()` reads the current state of `rx/tx/sg/tso/ufo/gso/gro/lro` and needs `link.read`; `net.link.setOffloads()` can change only these features and needs `link.offload` for the target interface. A single-path `net.route.replace/delete` must pass `dev`; a multipath request uses 1 to 64 `nexthops` instead, each with `dev`, an optional `gateway`, `weight=1..256` and `onlink`, and cannot also pass a top-level `dev/gateway`. At runtime every next hop is matched against the `route.write` allow list, and the FIB slot gets an exclusive lease by destination, routing table and metric. The host feature is `control.net_multipath.v1`. Production plugins should preferably be granted interfaces they create themselves, such as `veer*`, `wan*` or `br*`; to work on physical or host interfaces such as `eth*` or `vmbr*`, these must be declared explicitly in the manifest.

The optional `remote_hosts`, `remote_cidrs` and `remote_ports` of a `net_access` entry limit the target domain names, the resolved IPs and the ports; a field that is not given does not limit its dimension, and one that is given must match. `remote_hosts` supports only exact domain names, `*`, or `*.example.com` with the wildcard at the far left; the raw TCP/UDP/ICMP APIs accept only IPs, so this field may not be configured for them. The endpoint is checked for HTTP targets, DNS resolvers, connecting/receiving/hot updates of persistent sockets and UDP replies, and an endpoint that cannot be normalized is refused. `net.http.request` supports bounded HTTP/HTTPS, redirects within the same origin, TLS 1.2+, private CAs and mTLS; with a custom resolver, `net.dns`, `operations:["dns"]` and the range of resolver endpoints must be declared separately. `net.dns.lookup` supports `A/AAAA/IP/TXT/MX/SRV/CNAME/PTR` and UDP/TCP resolvers. The features are `control.http_client.v1` and `control.dns_client.v1`.

A persistent socket can be switched to event-driven reading with `net.socket.watch({handle,worker,handler,max_bytes})`: the host delivers `data/accept/eof/error` to `ctx.socket`, and reads the next batch of a socket only after the previous handler has returned. The watch state moves along in a transactional hot update; a watched handle refuses `read/accept` by hand, and `unwatch` brings the pull mode back. UDP sources and accepted TCP children that are not granted are just dropped, without closing the parent listener. The interface needs `worker` and the matching `net.tcp/net.udp` permission; the feature is `control.socket_events.v1`.

`net.namespace.get/list/ensure/delete/release/owned` and `net.tuntap.ensure/close/read/write/list/owned` are run only by the Linux parent process. An existing namespace in the allow list that does not belong to the plugin can be read and used but not deleted; namespaces and devices the plugin creates are recorded with an identity-aware ownership. Requests of `net.link/addr/route/rule/neigh` and `net.l2/udp/socket/http/dns` can name a namespace with `namespace`, and are then bound by `net.namespace`, `namespace_access` and the original interface permissions. When a plugin is disabled, uninstalled or recovered after a crash, the network resources inside are restored first by namespace identity, then TUN/TAP is closed and the namespaces the plugin made are deleted; when a namespace of the same name has been replaced, the new object is not cleaned up by mistake. `net.tuntap.read` reads at most 65535 bytes and waits at most 15 seconds, and `write` takes one packet as hexadecimal data; both are control plane interfaces and should not carry fast forwarding packet by packet. The features are `control.netns_provider.v1`, `control.netns_scoped.v1` and `control.tuntap_provider.v1`.

All netlink writes are protected by the host's resource leases. A link that was created is held by the plugin; for an existing interface the master, state, MTU, ARP, promiscuous mode, offloads, GSO, addresses and routes are recorded per attribute as they were before the first change. They are restored when the plugin becomes inactive; when that fails the lease is kept and tried again, and after a reboot of Linux or a change of the interface's identity the old state is not written to the new device. `net.lease.list()` returns `{type,key,metadata,created_at,updated_at}` of this plugin, and `net.lease.restore(type,key)` restores and releases one lease. `net.link.delete()` can delete only links the plugin created and holds.

The built-in stores of the control plane have fixed or configurable quotas: per plugin at most 1024 `kv` records, each with at most 64 KiB of canonical JSON; per plugin at most 128 `secret` records of at most 4 KiB; blobs by default 64 MiB per object, 1024 objects/256 MiB per plugin and 2 GiB in all, with chunks of at most 1 MiB per IPC; a line of a plugin log is cut at 4 KiB; per plugin at most 64 named timers and 16 named workers, with at most 16 KiB of payload per timer and at most 1 MiB of payload/result per worker call.

`__kv` and `__secret` are internal resource names of the control plane, and plugins cannot declare them with `plugin.resource()` or `control.resource_access`; the plugin resource API over HTTP and the RPC of plugin UIs expose only the resources the plugin registered explicitly.

`ebpf.mapPut/mapDelete/mapClear` can write only the plugin's own configuration maps. Shared runtime maps (including `tc_prog_chain_v4`, `tc_plugin_ctx_v4`, `tc_plugin_ctx_v6`, `tc_plugin_metrics` and `xdp_prog_chain`) are reserved, and cannot be written, deleted from or cleared even with `ebpf.map_write`. `mapClear` may clear only maps with `max_entries <= 16384`; array and per-CPU array maps are set to zero in place, and other maps have their existing keys deleted. Plugins should delete larger configuration tables in batches by key. `ebpf.mapGetPerCPU` returns an array of hexadecimal values by possible CPU without the alignment padding, so that the plugin can add up per-CPU statistics. `ebpf.mapScan(object, map, {cursor,limit,max_bytes})` reads ordinary key/value maps with a best-effort cursor, with `limit <= 256` and at most 1 MiB of raw keys and values per call; at the end `done=true` and `cursor=""`.

To consume a private BPF ring buffer of the plugin continuously, register `ebpf.ringSubscribe({id,object,map,worker,handler,...})`. This API needs `ebpf.load`, `ebpf.map_read` and `worker`, and allows one consumer per object/map; the reader uses its own bounded queue and pushes to a persistent worker, and when the queue is full or the plugin's pending payload reaches 16 MiB, new batches are dropped instead of slowing the dataplane. `ebpf.ringStats()` returns statistics of reads, deliveries, drops and handler errors. For diagnosis on demand, `ebpf.ringRead(object, map, {max_records,max_bytes,timeout_ms})` still pulls batches of at most 256 records, 1 MiB and 15 seconds; while there is a push subscription the same map cannot be pulled. Neither can read maps Veer reserves, and neither hands the map's FD to the isolated child process. The host features are `ebpf.ring_push.v1` and `ebpf.bounded_reads.v1`.

A plugin's UI calls these APIs through the RPC bridge `VeerPluginHost` the host injects. `VeerPluginHost.data.upsert(resource, key, data, options)` tries an update first and falls back to a create only on `404`; other runtime/API errors are rejected as they are, so that the real cause is not hidden. When an RPC fails, the Error the promise rejects with has the fields `payload`, `status`, `runtime_status` and `runtime_error`; plugin pages should show `runtime_error` or `runtime_status.last_error` first rather than just a general error text. The injected `VeerPluginHost.errorText(error)` and `VeerPluginHost.notifyError(error)` already do this.

### RuleStatus

```json
{
  "id": 1,
  "in_interface": "eth0",
  "in_ip": "203.0.113.10",
  "in_port": 2222,
  "out_interface": "vmbr0",
  "out_ip": "198.51.100.10",
  "out_source_ip": "",
  "out_port": 22,
  "protocol": "tcp",
  "remark": "vm-a ssh",
  "tag": "vm",
  "enabled": true,
  "transparent": false,
  "engine_preference": "auto",
  "status": "running",
  "effective_engine": "kernel",
  "effective_kernel_engine": "tc",
  "kernel_eligible": true
}
```

Runtime fields added:

- `status`: `running` / `stopped` / `error`
- `effective_engine`: `userspace` / `kernel`; in a veer built [without userspace forwarding](EDITIONS.md), a rule the kernel does not carry has `none`
- `effective_kernel_engine`: `tc` / `xdp` / `mixed`
- `kernel_eligible`: whether the rule meets the conditions for the kernel
- `kernel_reason`: the reason when it does not
- `fallback_reason`: the reason when it meets the conditions but fell back in the end

### SiteStatus

```json
{
  "id": 1,
  "domain": "app.example.com",
  "listen_ip": "203.0.113.10",
  "listen_interface": "eth0",
  "backend_ip": "198.51.100.10",
  "backend_source_ip": "",
  "backend_http_port": 80,
  "backend_https_port": 443,
  "quic": true,
  "tag": "vm",
  "enabled": true,
  "transparent": false,
  "status": "running"
}
```

### PortRangeStatus

```json
{
  "id": 1,
  "in_interface": "eth0",
  "in_ip": "203.0.113.10",
  "start_port": 30000,
  "end_port": 30100,
  "out_interface": "vmbr0",
  "out_ip": "198.51.100.20",
  "out_source_ip": "",
  "out_start_port": 30000,
  "protocol": "tcp+udp",
  "remark": "vm-b game",
  "tag": "game",
  "enabled": true,
  "transparent": false,
  "status": "running",
  "effective_engine": "kernel",
  "effective_kernel_engine": "tc",
  "kernel_eligible": true
}
```

### EgressNATStatus

```json
{
  "id": 1,
  "parent_interface": "vmbr0",
  "child_interface": "tap100i0",
  "out_interface": "eth0",
  "out_source_ip": "203.0.113.10",
  "protocol": "tcp+udp+icmp",
  "nat_type": "symmetric",
  "enabled": true,
  "status": "running",
  "effective_engine": "kernel",
  "effective_kernel_engine": "tc",
  "kernel_eligible": true
}
```

### ManagedNetworkStatus

```json
{
  "id": 2,
  "name": "vmbr",
  "bridge_mode": "existing",
  "bridge": "vmbr0",
  "bridge_mtu": 0,
  "bridge_vlan_aware": false,
  "uplink_interface": "eno1",
  "ipv4_enabled": true,
  "ipv4_cidr": "192.168.4.1/24",
  "ipv4_gateway": "",
  "ipv4_pool_start": "192.168.4.2",
  "ipv4_pool_end": "192.168.4.254",
  "ipv4_dns_servers": "8.8.8.8",
  "ipv6_enabled": true,
  "ipv6_parent_interface": "eno1",
  "ipv6_parent_prefix": "2402:db8:1::/64",
  "ipv6_assignment_mode": "single_128",
  "auto_egress_nat": true,
  "remark": "",
  "enabled": true,
  "child_interface_count": 3,
  "generated_ipv6_assignment_count": 3,
  "generated_egress_nat": true,
  "reservation_count": 2,
  "preview_warnings": [],
  "repair_recommended": false,
  "ipv4_runtime_status": "running",
  "ipv4_runtime_detail": "listening for dhcpv4",
  "ipv6_runtime_status": "running"
}
```

Fields added:

- `bridge_mode`: `create` / `existing`
- `generated_ipv6_assignment_count`: the number of IPv6 assignments generated automatically
- `generated_egress_nat`: whether egress NAT is generated automatically
- `preview_warnings`: hints computed from the current interface topology
- `repair_recommended` / `repair_issues`: whether a repair of the managed network is recommended
- `ipv4_*` / `ipv6_*`: the runtime state and counters of the managed network

### ManagedNetworkReservationStatus

```json
{
  "id": 1,
  "managed_network_id": 2,
  "mac_address": "bc:24:11:84:f5:2c",
  "ipv4_address": "192.168.4.6",
  "remark": "SelfWindows / net0",
  "managed_network_name": "vmbr",
  "managed_network_bridge": "vmbr0"
}
```

### ManagedNetworkReservationCandidate

```json
{
  "managed_network_id": 1,
  "managed_network_name": "vmbr",
  "managed_network_bridge": "vmbr0",
  "pve_vmid": "104",
  "pve_guest_name": "SelfWindows",
  "pve_guest_nic": "net0",
  "child_interface": "tap104i0",
  "mac_address": "bc:24:11:84:f5:2c",
  "suggested_ipv4": "192.168.4.6",
  "ipv4_candidates": [
    "192.168.4.6",
    "192.168.4.7",
    "192.168.4.8"
  ],
  "suggested_remark": "SelfWindows / net0",
  "status": "available"
}
```

When the candidate already matches an existing reservation, these are added:

- `existing_reservation_id`
- `existing_reservation_ipv4`
- `existing_reservation_remark`

### IPv6Assignment

```json
{
  "id": 1,
  "parent_interface": "eno1",
  "target_interface": "tap100i0",
  "parent_prefix": "2402:db8:100::/48",
  "assigned_prefix": "2402:db8:100:1::/64",
  "address": "2402:db8:100:1::",
  "prefix_len": 64,
  "remark": "vm-a ipv6",
  "enabled": true,
  "ra_advertisement_count": 8,
  "dhcpv6_reply_count": 0,
  "runtime_status": "running"
}
```

Meaning:

- `/128` means that the target side uses this single address
- `/64` is usual for a subnet on the target side and SLAAC
- other prefix lengths suit the delegation of a prefix downstream
- this does not bind the address to the host's `target_interface`

### WorkerListResponse

```json
{
  "page": 1,
  "page_size": 20,
  "total": 5,
  "binary_hash": "abc123",
  "dataplane": {
    "status": "applied",
    "desired_generation": 12,
    "applied_generation": 12,
    "pending_generations": 0
  },
  "plugins": {
    "status": "applied"
  },
  "workers": [
    {
      "kind": "kernel",
      "index": 0,
      "status": "running",
      "binary_hash": "abc123",
      "rule_count": 2,
      "rules": []
    },
    {
      "kind": "egress_nat",
      "index": 0,
      "status": "running",
      "binary_hash": "abc123",
      "egress_nat_count": 1,
      "egress_nats": []
    }
  ]
}
```

Possible values of `kind`:

- `kernel`
- `rule`
- `range`
- `egress_nat`
- `shared`

Common values of `status`:

- `running`
- `stopped`
- `draining`
- `error`

`dataplane` and `plugins` are the diagnostic views of reconcile, available after authentication. On failure they also return `retry_count`, `last_error`, `last_attempt_at` and `last_applied_at`; do not put these error details into anonymous logs or on a public status page.

### KernelRuntimeResponse

`GET /api/kernel/runtime` is a debugging view of the runtime; common key fields:

```json
{
  "available": true,
  "available_reason": "selected tc kernel engine",
  "kernel_capabilities": {},
  "kernel_xdp_native": {
    "available": true,
    "devices": [
      {"name": "eno1", "ifindex": 3, "type": "device", "native": true, "redirect_target": false, "features": ["basic", "redirect", "xsk-zerocopy"]}
    ]
  },
  "default_engine": "auto",
  "configured_order": ["tc", "xdp"],
  "traffic_stats": true,
  "tc_diagnostics": false,
  "kernel_tc_flow_cache": true,
  "device_table": true,
  "tcp_latency": true,
  "ipv6_maps": true,
  "kernel_tcp_established_idle_timeout_seconds": 0,
  "kernel_tcp_established_idle_timeout_mode": "auto",
  "active_rule_count": 12,
  "active_range_count": 3,
  "retry_pending": false,
  "dismissed_note_keys": [],
  "engines": [
    {
      "name": "tc",
      "available": true,
      "degraded": false,
      "loaded": true,
      "ipv6_maps": true,
      "active_entries": 128,
      "attachments": 6,
      "attachment_summary": "eno1(3)/forward, eno1(3)/reply",
      "attachment_api": "tcx",
      "flow_cache": true,
      "nat_port_min": 20000,
      "nat_port_max": 32767,
      "tcp_established_idle_timeout_mode": "auto",
      "tcp_established_idle_timeout_seconds": 3600,
      "tcp_established_idle_timeout_auto_tier": "high"
    }
  ]
}
```

`nat_port_min` / `nat_port_max` is the range of ports the kernel NAT really assigns: the configured `kernel_nat_port_min` / `kernel_nat_port_max` without the host's ephemeral port range, taking the larger part that is left (the example above is the default with Linux's default ephemeral ports 32768–60999). This keeps NAT mappings from taking replies to the host's own connections.

The fields of the TC flow cache also have two levels. The top-level `kernel_tc_flow_cache` is the configured value (`true` when not configured). `flow_cache` of the TC engine being `true` means that the core programs are writing and using the fast path records in the connection entries (`diag_flow_cache_hit` is the number of packets sent straight from a record); when it is configured but not in effect, `flow_cache_disabled_by` names the experimental feature that is the cause (`kernel_tc_reply_l2_cache` or `kernel_tc_redirect_neigh_fast`). Traffic statistics do not affect the cache: the example above has both on, and packets sent from a record count in the rule's traffic too.

`device_table` being `true` means that the device table is enabled in the configuration (`device_table`, read at start, see [DEVICES.md](DEVICES.md)), not that the TC dataplane has been loaded successfully; the field is left out when it is off. `tcp_latency` says the same of the handshake times.

`ipv6_maps` of an engine being `true` means that this engine's IPv6 rule, flow and NAT maps have their full capacity; when `kernel_ipv6_maps` is off (the default) and the engine has no IPv6 rules yet, these maps are placeholders with 1 entry and the field is left out. The top-level `ipv6_maps` is `true` when any loaded engine has `true`, and is left out otherwise. `ipv6_maps_growth_ready` of an engine is `true` only when the engine has IPv6 rules, kept the placeholders for the time being because the IPv6 old bank had not drained, and that old bank has now drained (the rebuild that follows creates the IPv6 maps at full capacity); it is left out otherwise. See [KERNEL.md](KERNEL.md#ipv6-maps-on-demand).

The fields of the idle timeout of established TCP connections have two levels:

- The top-level `kernel_tcp_established_idle_timeout_seconds` is the configured value; `0` means `auto`, a positive number a fixed number of idle seconds
- `tcp_established_idle_timeout_seconds` inside an engine is the value in effect for it at the moment; in auto mode it changes with the fill level of the flow map
- The levels `low/moderate/high/critical` of auto use 24 hours, 6 hours, 1 hour and 10 minutes
- They hold for connections the client completed. One the server answered but the client never confirmed (a SYN from a spoofed address, a port scan) is removed after 60 seconds without a packet
- The fill reaching 50%, 70% and 85% enters `moderate/high/critical`; a level is left only below 45%, 65% and 80%, so that it does not flap around a threshold

`kernel_helper_module` describes the optional `veer_kfuncs` module: `compiled`, `loaded`, `available`, `reason`, and the installation state `kernel_release` (the running kernel), `module_path` (the module path for it), `module_installed` and `other_module_releases` (kernels that have a module but are not running, usually the versions before an upgrade). When the binary supports the module, the module is not loaded and there is no module file for the current kernel: if a module was installed for another kernel (usually after a kernel upgrade), `reason` says which version is missing, `rebuild_command` gives the `veer kfuncs build` command for the host, and the kernel runtime page of the WebUI shows a hint that can be closed; if no module was ever installed, `reason` is `not installed`, with neither a rebuild command nor a hint. The dataplane uses the basic path in both cases. When the module is loaded and the current kernel has a module file, `loaded_srcversion` and `installed_srcversion` are their srcversions and `loaded_matches_installed` says whether they come from the same sources (left out when either has no srcversion); when they differ, `reload_hint` explains that a hot update keeps the loaded module and only a full restart loads the new file. When DKMS was registered with `veer kfuncs dkms install`, `dkms_version` is the registered package version (this also counts as having installed the module, so a missing module for the current kernel gives `reason` and `rebuild_command` too). `auto_build` is the record of the latest automatic build for the current kernel: `origin` is `boot` (the daemon built it in the background after booting) or `dkms` (when the kernel was installed), and `state` is `queued`, `building`, `built`, `checked` (before the kernel has booted DKMS can only check that it compiles, without BTF) or `failed`, with `reason`, `source` (the first 8 digits of the SHA-256 of the module sources), `headers_missing`, `started_at`, `finished_at` and, on failure, the end of the build output in `output`. While the build after booting is running or when it failed, the end of `reason` says so (see "Rebuilding automatically after a kernel upgrade" in [KERNEL.md](KERNEL.md)).

`kernel_capabilities` are the host's capabilities, probed once when the process starts: `tc` is attaching with clsact + cls_bpf, `tcx_attach` is attaching with tcx from Linux 6.6 on (the TC engine prefers it when available; `attachment_api` of the TC engine says which is in use), and `xdp_generic` is the result of a trial attach on `lo` in generic mode.

Native XDP depends on the driver of each card and has its own field, `kernel_xdp_native`: from Linux 6.3 on the XDP features of every interface (except `lo`) are read through netdev netlink, read-only, without attaching a program. `native` means that the driver can run XDP programs directly; `redirect_target` means that an XDP program on another interface can redirect packets to it, which drivers such as Intel igb/ixgbe/i40e report only once they have an XDP program themselves; `features` are all flags the kernel reports. On earlier kernels `available` is `false` with the reason in `reason`, and the XDP engine still tries native first when attaching. `attachment_mode` of the XDP engine is the actual result: `driver`, `generic` or `mixed`.

It also has many debugging fields, for example:

- the capacity and fill of maps
- `degraded` / `degraded_reason`: the degraded state, and its reason, when a map's capacity is lower than expected
- `flows_map_old_capacity_v4/v6`, `nat_map_old_capacity_v4/v6`: the capacity of the old map bank that is still kept and counted during a migration; not being zero is not a leak, and it returns to 0 once the last connection of the bank has ended
- `nat_map_entries`, `nat_map_entries_v4/v6`: the number of kernel NAT mappings, that is exclusive ports (full cone, and connections made before ports were shared) plus the mappings on shared ports; `nat_map_peer_entries` is the number of mappings on shared ports, and `nat_map_shared_ports` the number of shared ports (including those being reclaimed), which are not counted as mappings. Symmetric egress NAT and non-transparent port forwards share ports by peer, see `kernel_nat_port_min` / `kernel_nat_port_max` in the README
- the attach mode and the health of attachments
- retry / self-heal / cooldown / backoff
- the state of netlink recovery and attachment healing
- dismissed note keys
- traffic stats / diagnostics
- the configured mode of the idle timeout of established TCP connections, with the value and auto level in effect for TC and XDP
- information on the latest reconcile / maintain / prune; `last_reconcile_preserved` is the number of existing items kept to preserve connections

A hot restart or a live update keeps active connections first and may therefore use old maps with a smaller capacity for a while. The engine then says through `degraded` and `degraded_reason` that the capacity is below what is expected. The runtime heals itself once the old flows have drained; if you need the larger capacity at once, do a cold restart. `*_old_capacity_*` not being zero means that the old bank still counts during the migration; [KERNEL.md](KERNEL.md#when-the-flow-and-nat-maps-stay-in-use) says when a restart makes one.

The monitoring loop checks for this every 30 seconds: when an engine is degraded and there are no entries in the flow and NAT maps (including the old bank), it is rebuilt once even without a change of rules and gets new maps with the expected capacity (log: `degraded runtime is idle and eligible for fresh map growth`; afterwards `last_reconcile_mode` of the engine is `rebuild` and `degraded` is gone). When the capacity is still too small after such a rebuild (the kernel refused the larger map, for example, and the existing programs and maps keep running), `map_growth_backoff` of the engine is `true` and no rebuild is made for more capacity for 10 minutes; rebuilds caused by changed rules are not affected. The field is left out otherwise.

When the larger maps would not fit into the memory the kernel has available (`MemAvailable`, with a 16th of the host's memory to stay free, at least 32 MiB and at most 512 MiB), the engine keeps its maps: `map_growth_memory_pressure` of the engine is `true`, `degraded_reason` ends with how much memory the larger maps need and how much is available, and the monitoring loop asks for no rebuild until the memory is there. Rebuilds caused by changed rules keep the size as well (log: `flow/nat maps stay at`). The field is left out otherwise.

`kernel_maps_on_demand` being `true` means that the flow and NAT maps of the engines take memory for an entry only when a connection adds it (`BPF_F_NO_PREALLOC`) and start at the largest size the host's memory tier allows; `kernel_flows_map_base_limit`, `kernel_nat_map_base_limit` and `kernel_egress_nat_auto_floor` are then those sizes. It is the default on Linux 6.6 and later, unless `kernel_maps_preallocate` is set; the field is left out otherwise. See [README.md](README.md#adaptive-map-capacity).

`kernel_receive_steering` being `true` means that Veer spreads the packets received on ports with too few receive queues over the CPUs (`kernel_receive_steering`, "Spreading received packets over the CPUs" in [the manual](README.md)). `kernel_receive_steering_ports` then has an item per port: `interface`, `queues` (its receive queues), `cpus` (the CPUs its packets may go to), `state` and `error`. `state` is `on` (spread by Veer), `queues` (left alone, it has a queue for every CPU, or there is one CPU), `kept` (somebody else set the CPUs) or `failed`, with the reason in `error`. Both fields are missing when the setting is off.

`diag_map_alloc_fail` of an engine counts flow records and NAT port reservations of connections that failed because the kernel had no memory for the element (`-ENOMEM`). Only maps without preallocated elements allocate memory on an update; a full map is not counted here. The field is left out while it is zero.

## Endpoints in detail

## 1. Discovery

### 1.0 Health, metrics and profiling on the host

`GET /healthz`

Purpose:

- tells whether the HTTP service process is alive
- needs no Bearer token

Example response:

```json
{
  "status": "ok"
}
```

`GET /readyz`

Purpose:

- tells whether the Veer runtime on this host is ready, not just whether the process has finished starting
- checks continuously whether the control plane generation has been applied, and whether the userspace workers that carry active rules and ranges, the shared proxy and all enabled egress NAT have reached the expected kernel runtime
- does not probe the forwarding backends and does not check forwarding end to end
- needs no Bearer token; returns only the state and the generation counters, no internal error texts. The full errors are in `GET /api/workers`, after authentication

While starting, or when a required runtime component is not ready, it returns `503`:

```json
{
  "status": "starting",
  "ready": false,
  "dataplane": {
    "status": "pending",
    "desired_generation": 12,
    "applied_generation": 11,
    "pending_generations": 1
  },
  "plugins": {
    "status": "applied"
  }
}
```

Once ready it returns `200`:

```json
{
  "status": "ready",
  "ready": true,
  "dataplane": {
    "status": "applied",
    "desired_generation": 12,
    "applied_generation": 12,
    "pending_generations": 0
  },
  "plugins": {
    "status": "applied"
  }
}
```

`plugins.status=error` means that the desired state of enabled plugins has not been applied completely; it is tried again in the background with a backoff, and `/readyz` stays at `503` until the running state has converged.

Once the first generation has been applied, `/readyz` keeps returning `200` while later reconciles are in progress (`dataplane.status=pending`), because the dataplane goes on forwarding with the state applied before. Starting or stopping a guest causes a reconcile, for example, and monitoring and load balancers do not see a short unhealthy moment because of it. `503` is returned only when:

- a reconcile failed;
- a reconcile has been pending for more than 30 seconds;
- a worker has an error.

After the process starts or hot-restarts it still returns `503` until the first generation has been applied.

`GET /metrics`

Purpose and limits:

- prints the runtime metrics of plugins in the Prometheus text exposition format
- supports only `GET` and needs a Bearer token; for a monitoring system a [read-only key](#read-only-keys) is enough
- the `Content-Type` of the response is `text/plain; version=0.0.4; charset=utf-8`
- at present it has only the `veer_plugin_*` metrics of plugins; it is not an interface for metrics of core rules, ranges, egress NAT or whole forwarding paths

`GET /debug/pprof/`

Purpose and limits:

- the path and the authentication are those of the Go version: it needs `Authorization: Bearer <api_key>` and returns `401` without it
- the Rust version has no Go runtime profiles: authenticated requests always get `501`, with a text that says to sample with perf instead (docs/RIIR.md 5.1)

Example:

```bash
perf record -g -p "$(pgrep -o -x veer)" -- sleep 25
perf report
```

### 1.1 Get the simplified list of interfaces

`GET /api/interfaces`

Purpose:

- fills the interface lists in the forms for rules, ranges, sites and egress NAT
- returns the IPs of each interface as a list of strings
- leaves out by default interfaces that a plugin marked as internal plumbing and still holds (the pipeline end of a WAN border, for example); `?include_internal=true` returns all interfaces

### 1.2 Get the network topology of the host

`GET /api/host-network`

Purpose:

- gives the forms for managed networks and IPv6 assignments a more complete view of the host's network
- returns `addresses` split by address family
- like `GET /api/interfaces`, it leaves out the internal interfaces of plugins by default, and `?include_internal=true` returns all interfaces

### 1.3 Get the list of tags

`GET /api/tags`

Example response:

```json
["vm", "prod", "game"]
```

### 1.4 Get the plugin catalog

`GET /api/plugins`

Purpose:

- lists the built-in plugin `veer_core` and describes the `veer` pipeline
- lists the slim manifests and registered surfaces of external plugins in `plugins_dir`
- shows validation errors of plugin manifests and registered surfaces, so that they do not make the start fail
- lets a plugin management UI or an external console discover the capabilities

Notes:

- the directory of external plugins is `plugins` by default
- a missing directory of external plugins is not an error
- `plugins_enabled = false` is the default; it only turns off scanning and running external plugins and does not hide the built-in `veer_core`. It must be set to `true` by hand to start the control plane of external plugins
- `plugins_dataplane_enabled = false` is the default; only with both `plugins_enabled` and this set to `true` may external TC/XDP plugins enter the pipeline of the interfaces, or may the host load native Netfilter hook links
- `plugins_min_sandbox_level = "full"` is the default; a process hosted for a plugin (`process.start`) is refused when the cgroup resource limits cannot be set up. It can be lowered explicitly for debugging on an old kernel
- `plugins_require_signed_packages = true` is the default (in the host's configuration); the package manager does not accept `approve_unsigned` as an override, but any v2 package that contains its public key and has a valid signature can be applied after its publisher status has been reviewed, without writing the key into the trust store first; verified history and TUF targets can be applied too
- Plugins are installed, updated, rolled back and removed only by root on the host (`veer plugin`, through the local socket); the WebUI has no entries for them, nor for repositories and publishers. `runtime.remote_install_enabled` is always `false` and `runtime.exec_enabled` always `true`, like the fields of the same names in `GET /api/plugin-admin/status`: a plugin that declares `exec` may run programs. `plugins_remote_install_enabled` of earlier versions is retired and changes nothing
- External plugins can be enabled and disabled while running with `POST|PUT /api/plugins/<id>/state`. The disabled state is stored and stays after a restart. Disabling does not delete the plugin's resource records, but stops its instance, timers, UI/assets/API surface and TC/XDP/Netfilter hooks, and the synthetic forward, egress NAT, DHCPv4 and IPv6 assignment plans it made
- Changes in the plugin source directory are scanned within about 2 seconds (or every 2 seconds when the directory cannot be watched) and only mark an update as waiting; `veer plugin reload [ID...]` on the host checks and applies the candidate snapshot (so does a restart of the service). When applying fails, the old plugin instance, static assets and dataplane keep running. Ordinary files are hashed by content with a bounded SHA256; very large files count only with their metadata
- For external plugins that register objects with `ebpf.loadObject()`, the existence and path of the object, the optional sha256, the program section/type and the references of hooks are checked; when a check fails the plugin returns `status=error`
- The static assets of a plugin are at `/api/plugins/<id>/assets/` and need the Bearer token as well
- `runtime.external_dataplane_attach=false` means that external plugins are not loaded into the dataplane; `true` means that trusted TC/XDP/Netfilter objects may be loaded by the contract of their placement. Objects of TC ABI v2 must declare the shared `tc_prog_chain_v4`, while Netfilter objects attach a native `bpf_link` directly and do not use the TC prog-array. Interfaces, hooks or namespaces that were not declared are never attached by themselves; in production enable it only for trusted objects

### 1.5 Get the plugin SDK contract

`GET /api/plugin-sdk-contract`

Returns the versioned contracts generated from this binary: the control API, features, resource limits, event bus, persistent operations and the TC/XDP/Netfilter pipelines. `control.capabilities` of contract v9 gives for each method `permissions`, `any_permissions`, `conditional_permissions`, `phases`, `contexts`, `max_request_bytes` and `max_response_bytes`; `operations` gives the set of operation states and the limits for their number, fields, total storage and retries; `control_methods` is a compatibility list generated from the same registry. `tc_pipeline` describes the directions and stages of ABI v2, `xdp_pipeline` the prog-array with 24 entries, the limit of 8 hooks and the restriction to ingress with explicit interfaces, and `netfilter_pipeline` the families, native hooks, semantic phases, namespace scope and the limit of placements. The endpoint needs a Bearer token and supports only `GET`; a third-party installer can compare `runtime.control_api_abi`, `runtime.tc_pipeline_abi` and `runtime.features` before staging. A local CI can check the same structure strictly with `veer plugin contract --check sdk/plugin/api-contract.json`.

## 2. Rules

### 2.1 List rules

`GET /api/rules`

Supported filters:

- `id` / `ids`
- `tag` / `tags`
- `protocol` / `protocols`
- `enabled`
- `transparent`
- `status` / `statuses`
- `in_interface`
- `out_interface`
- `in_ip`
- `out_ip`
- `out_source_ip`
- `in_port`
- `out_port`
- `q`

Notes:

- `protocol` supports `tcp`, `udp` and `tcp+udp`
- `status` supports `running`, `stopped` and `error`
- `q` matches `id`, remark, tag, interface, IP, port, protocol, state and the engine fields

### 2.2 Add a rule

`POST /api/rules`

Example body:

```json
{
  "in_interface": "eth0",
  "in_ip": "203.0.113.10",
  "in_port": 2222,
  "out_interface": "vmbr0",
  "out_ip": "198.51.100.10",
  "out_source_ip": "",
  "out_port": 22,
  "protocol": "tcp",
  "remark": "vm-a ssh",
  "tag": "vm",
  "transparent": false,
  "engine_preference": "auto"
}
```

Rules:

- Required: `in_ip`, `in_port`, `out_ip`, `out_port`
- `protocol` can be `tcp`, `udp` or `tcp+udp`
- Without `protocol` the default is `tcp`
- `engine_preference` can be `auto`, `userspace` or `kernel`
- Without `engine_preference` the default is `auto`
- A new rule has `enabled = true`
- With `transparent = true`, `out_source_ip` must be left out
- With `transparent = true`, `out_ip` cannot be an address of the host itself (`127.0.0.0/8` or an address on one of its cards)
- When `out_ip` is an address of the host itself, the rule is forwarded in userspace and not in the kernel, with the reason in `fallback_reason`
- A veer built [without userspace forwarding](EDITIONS.md) refuses rules the kernel can never forward (`400`, with the field named in `issues`): `engine_preference` is `userspace`, `in_interface` or `out_interface` is missing, `in_ip` and `out_ip` are of different address families, or `out_ip` is an address of the host itself. The same applies to port ranges. Other rules that cannot be forwarded for the time being have `status` `error`, and `runtime_error` starts with `not forwarded:` and gives the reason; this does not affect `/readyz`
- IPv6 rules can be created, but the conditions for the transparent path and for the kernel are still mainly to be understood for IPv4

### 2.3 Update a rule

`PUT /api/rules`

The body is like that for adding, but must contain `id`.

Notes:

- An update keeps the existing `enabled`
- A successful update distributes the rules and plans the engines again

### 2.4 Enable or disable a rule

`POST /api/rules/toggle?id=<rule_id>`

Automated clients should set an explicit state with `POST /api/rules/enabled?id=<rule_id>&enabled=true` or `enabled=false`. Sending it again does not reverse the state, and enabling still checks for listener conflicts; `enabled` must be exactly one `true` or `false`. The old `toggle` endpoint is kept, but is not suited to a direct retry after a timeout.

Example response:

```json
{
  "id": 1,
  "enabled": false
}
```

### 2.5 Delete a rule

`DELETE /api/rules?id=<rule_id>`

Response on success:

```json
{
  "status": "deleted"
}
```

### 2.6 Validate a batch of rules

`POST /api/rules/validate`

Purpose:

- checks the fields, the existence of interfaces and conflicts before anything is written

Fields of the body:

- `create`
- `update`
- `delete_ids`
- `set_enabled`

On success it returns `valid = true` and the normalized content. On failure it returns `valid = false`, `error` and `issues`.

### 2.7 Write rules in a batch

`POST /api/rules/batch`

Fields of the body:

- `create`
- `update`
- `delete_ids`
- `set_enabled`

Notes:

- runs as one transaction
- distributes the rules only once

## 3. Sites

### 3.1 List sites

`GET /api/sites`

Returns `[]SiteStatus`.

### 3.2 Add a site

`POST /api/sites`

Example body:

```json
{
  "domain": "app.example.com",
  "listen_ip": "203.0.113.10",
  "listen_interface": "eth0",
  "backend_ip": "198.51.100.10",
  "backend_source_ip": "",
  "backend_http_port": 80,
  "backend_https_port": 443,
  "quic": true,
  "tag": "vm",
  "transparent": false
}
```

Rules:

- Required: `domain`, `backend_ip`
- `domain` is normalized to a lowercase ASCII DNS host name (IDNA) without the trailing root dot; URLs, ports and wildcards are not accepted. Normalized domains must be unique per protocol, and conflicting old records report a failure instead of overwriting a route at random
- At least one of `backend_http_port` and `backend_https_port` is not `0`
- `quic` is `false` by default; when it is `true`, `backend_https_port` must not be `0`
- QUIC uses UDP `443` at the entry and `backend_https_port` as the UDP port of the backend, and takes part in the conflict check of listeners with ordinary UDP rules/ranges
- QUIC routing supports the SNI of v1/v2 Initial packets; Veer forwards the datagrams as they are and does not terminate TLS. ECH, connection migration, and a rotation to unknown CIDs when one client endpoint uses several connections are not guaranteed to work at present
- An empty `listen_ip` means `0.0.0.0`
- With `transparent = true`, `backend_source_ip` must be left out
- With `transparent = true`, `backend_ip` cannot be an address of the host itself (`127.0.0.0/8` or an address on one of its cards)
- A new rule has `enabled = true`
- IPv6 listeners and backends of sites work through the ordinary shared proxy; the transparent mode is limited to IPv4

### 3.3 Update a site

`PUT /api/sites`

`id` is required.

### 3.4 Enable or disable a site

`POST /api/sites/toggle?id=<site_id>`

Automated clients should set an explicit state with `POST /api/sites/enabled?id=<site_id>&enabled=true` or `enabled=false`; sending it again does not reverse the state. The response has the same structure as that of `toggle`.

### 3.5 Delete a site

`DELETE /api/sites?id=<site_id>`

## 4. Port ranges

### 4.1 List ranges

`GET /api/ranges`

Returns `[]PortRangeStatus`.

### 4.2 Add a range

`POST /api/ranges`

Example body:

```json
{
  "in_interface": "eth0",
  "in_ip": "203.0.113.10",
  "start_port": 30000,
  "end_port": 30100,
  "out_interface": "vmbr0",
  "out_ip": "198.51.100.20",
  "out_source_ip": "",
  "out_start_port": 30000,
  "protocol": "tcp+udp",
  "remark": "vm-b game",
  "tag": "game",
  "transparent": false
}
```

Rules:

- Required: `in_ip`, `start_port`, `end_port`, `out_ip`
- `start_port <= end_port`
- `protocol` can be `tcp`, `udp` or `tcp+udp`
- Without `protocol` the default is `tcp`
- `out_start_port = 0` means the same as `start_port`
- The last target port `out_start_port + end_port - start_port` must not be above `65535`; old configurations and the ranges a worker receives are checked too
- With `transparent = true`, `out_source_ip` must be left out
- With `transparent = true`, `out_ip` cannot be an address of the host itself (`127.0.0.0/8` or an address on one of its cards)
- A new rule has `enabled = true`

The userspace workers of rules and ranges share a budget of listeners per process: `min(1024, RLIMIT_NOFILE / 8)` on Linux (at least 1 under a very low limit) and 1024 on other platforms. TCP+UDP takes two listeners per port. A range beyond the budget does not start part of its listeners and takes no further resources; its state reports the budget error clearly, and the range should be made smaller or forwarded by the kernel where possible. A range that succeeded in part tries only the failed listeners again and does not rebind healthy ports.

### 4.3 Update a range

`PUT /api/ranges`

`id` is required.

### 4.4 Enable or disable a range

`POST /api/ranges/toggle?id=<range_id>`

### 4.5 Delete a range

`DELETE /api/ranges?id=<range_id>`

## 5. Egress NAT

### 5.1 List egress NAT

`GET /api/egress-nats`

Returns `[]EgressNATStatus`.

### 5.2 Add egress NAT

`POST /api/egress-nats`

Example body:

```json
{
  "parent_interface": "vmbr0",
  "child_interface": "tap100i0",
  "out_interface": "eno1",
  "out_source_ip": "203.0.113.10",
  "protocol": "tcp+udp+icmp",
  "nat_type": "symmetric"
}
```

Rules:

- Required: `parent_interface`, `out_interface`
- `child_interface` is optional
- An empty `child_interface` takes over all child interfaces of `parent_interface` that can be taken over
- `child_interface = "*"` is normalized to an empty string
- `protocol` must contain one or more of `tcp`, `udp` and `icmp`
- Without `protocol` the default is `tcp+udp`
- `nat_type` can be `symmetric` or `full_cone`
- Without `nat_type` the default is `symmetric`
- `out_source_ip` is optional, but must be a local IPv4 address on `out_interface`
- Core egress NAT does not store a `redirect_mode`. When `out_interface` is an Ethernet device without ARP (the `veervpn*`/`veerwg*` borders of the VPN plugin, `veerwan`, a veth with ARP off), the TC path redirects directly with the device's own MAC as the source and destination MAC (like `prepared_l2`). This gives the same result as the kernel's neighbour resolution for such devices, but saves the FIB lookup per packet and `bpf_redirect_neigh`
- `parent_interface`, `child_interface` and `out_interface` must not overlap in an invalid way
- An enabled rule for a child interface overrides the parent's default rule per protocol; the other child interfaces and protocols keep inheriting the default exit, and the order of creation does not affect the priority
- Protocols that overlap cannot be configured twice for the same scope of interfaces; different child interfaces or protocols that do not overlap can coexist
- When an overriding rule has no interface or exit for the time being, or cannot be applied, the parent's default NAT does not take over its protocols; disabling or deleting the overriding rule brings the inheritance back
- When all current child interfaces and protocols of a default rule are overridden, its state is `overridden`; the configuration stays enabled and takes effect again when a child interface is added
- A new rule has `enabled = true`

### 5.3 Update egress NAT

`PUT /api/egress-nats`

`id` is required, and the update keeps the existing `enabled`.

### 5.4 Enable or disable egress NAT

`POST /api/egress-nats/toggle?id=<egress_nat_id>`

### 5.5 Delete egress NAT

`DELETE /api/egress-nats?id=<egress_nat_id>`

## 6. Managed networks

### 6.1 List managed networks

`GET /api/managed-networks`

Returns `[]ManagedNetworkStatus`.

### 6.2 Add a managed network

`POST /api/managed-networks`

Example body:

```json
{
  "name": "vmbr",
  "bridge_mode": "existing",
  "bridge": "vmbr0",
  "bridge_mtu": 0,
  "bridge_vlan_aware": false,
  "uplink_interface": "eno1",
  "ipv4_enabled": true,
  "ipv4_cidr": "192.168.4.1/24",
  "ipv4_gateway": "",
  "ipv4_pool_start": "192.168.4.2",
  "ipv4_pool_end": "192.168.4.254",
  "ipv4_dns_servers": "8.8.8.8",
  "ipv6_enabled": true,
  "ipv6_parent_interface": "eno1",
  "ipv6_parent_prefix": "2402:db8:1::/64",
  "ipv6_assignment_mode": "single_128",
  "auto_egress_nat": true,
  "remark": ""
}
```

Rules:

- Required: `name`, `bridge`
- `bridge_mode` can be `create` or `existing`
- Without `bridge_mode` the default is `create`
- `ipv6_assignment_mode` can be `single_128` or `prefix_64`
- When a guest's interface disappears (a virtual machine is destroyed, for example), Veer deletes the `/128` route it added for it on the bridge (`/64` with `prefix_64`). Every reconcile (including `reload-runtime`) also cleans up routes on the bridge that are inside `ipv6_parent_prefix`, have the length of the assignments, are `proto static` and are not used by any assignment, such as those left over from a hot restart or an old version
- `bridge_mtu` only has an effect in `create` mode, with a range of `0-65535`
- In `existing` mode `bridge_mtu` and `bridge_vlan_aware` are set to zero
- `existing` mode requires the bridge to exist on the host already
- A bridge without ports has no MAC (all 0) until its first port joins, and DHCPv4 cannot listen before that; the state says so. It recovers by itself when the first guest is connected, or you can give the bridge a fixed MAC (with `hwaddress` in `/etc/network/interfaces`, for example)
- `create` mode requires that the name of the bridge is not taken by an interface that is not a bridge
- A new rule has `enabled = true`

### 6.3 Update a managed network

`PUT /api/managed-networks`

`id` is required, and the update keeps the existing `enabled`.

### 6.4 Enable or disable a managed network

`POST /api/managed-networks/toggle?id=<managed_network_id>`

### 6.5 Delete a managed network

`DELETE /api/managed-networks?id=<managed_network_id>`

### 6.6 Make a create-mode bridge persistent

`POST /api/managed-networks/persist-bridge?id=<managed_network_id>`

Purpose:

- writes a bridge in `create` mode into `/etc/network/interfaces` of the host
- after it has been written, switches the managed network to `existing` mode

Supported only for:

- Linux
- `bridge_mode = create`

Example response on success:

```json
{
  "status": "persisted",
  "bridge": "vmbr7",
  "interfaces_path": "/etc/network/interfaces",
  "backup_path": "/etc/network/interfaces.forward.bak"
}
```

### 6.7 Reload the runtime of managed networks

`POST /api/managed-networks/reload-runtime`

In normal operation the reload is queued and runs asynchronously; example response:

```json
{
  "status": "queued"
}
```

`status = queued` only means that the request is in the host's reload queue, not that it has been applied. A special environment without a running reload loop may return `success` or `fallback` synchronously; a normal deployment should watch the result through `/api/managed-networks/runtime-status`.

### 6.8 Repair the host state of managed networks

`POST /api/managed-networks/repair`

Example response:

```json
{
  "status": "queued",
  "bridges": ["vmbr0"],
  "guest_links": ["tap100i0->vmbr0"]
}
```

When only part was repaired, it may also return:

```json
{
  "status": "partial",
  "bridges": ["vmbr0"],
  "error": "..."
}
```

`guest_links` may contain the names of links on the PVE guest side, such as `fwpr100p0->vmbr0`, `tap100i0->vmbr0` and `veth101i0->vmbr0`. Of a guest with `firewall=1` only `fwpr*` is put back on the bridge: its `tap*` or `veth*` belongs to the `fwbr*` that PVE makes for it (PVE's nftables firewall makes none; there the guest's own link is the bridge's port). Links in a `fwbr*`, or in the `<bridge>v<tag>` PVE makes for a VLAN on a bridge that is not VLAN aware, are never moved.

### 6.9 Get the reload state of managed networks

`GET /api/managed-networks/runtime-status`

The response fields include:

- `pending`
- `due_at`
- `last_requested_at`
- `last_request_source`
- `last_request_summary`
- `last_started_at`
- `last_completed_at`
- `last_result`
- `last_applied_summary`
- `last_error`

Meaning of the values:

- `last_result` is `success`, `partial` or `fallback`; it can be empty while a reload has not finished
- `last_request_source` is `manual`, `link_change`, `addr_change` or `drift_check`
- This is a snapshot of the latest reload overall and has no request ID. An automatic reload caused later by a link or address change or by the drift check may overwrite the fields of an earlier manual request, so callers cannot use it to follow one particular request

## 7. Fixed DHCPv4 reservations of managed networks

### 7.1 List reservations

`GET /api/managed-network-reservations`

Returns `[]ManagedNetworkReservationStatus`.

### 7.2 Get candidates for reservations

`GET /api/managed-network-reservation-candidates`

Purpose:

- offers candidates for a reservation with one click, from the MACs learned on the managed bridge and the guest metadata

Common fields:

- `suggested_ipv4`
- `ipv4_candidates`
- `suggested_remark`
- `status`
- `existing_reservation_*`

### 7.3 Add a reservation

`POST /api/managed-network-reservations`

Example body:

```json
{
  "managed_network_id": 1,
  "mac_address": "bc:24:11:84:f5:2c",
  "ipv4_address": "192.168.4.6",
  "remark": "SelfWindows / net0"
}
```

Rules:

- `managed_network_id` must exist, and the managed network must have `ipv4_enabled = true`
- `mac_address` must be a valid Ethernet MAC and is normalized to lower case when written
- `ipv4_address` must be inside the managed network's `ipv4_cidr`
- `ipv4_address` cannot be the gateway address of the managed network
- `ipv4_address` must be a usable host address
- Within one managed network, neither `mac_address` nor `ipv4_address` may conflict with an existing reservation

### 7.4 Update a reservation

`PUT /api/managed-network-reservations`

`id` is required.

### 7.5 Delete a reservation

`DELETE /api/managed-network-reservations?id=<reservation_id>`

Response on success:

```json
{
  "id": 12
}
```

## 8. IPv6 assignments

### 8.1 List IPv6 assignments

`GET /api/ipv6-assignments`

Returns `[]IPv6Assignment` with runtime counters:

- `ra_advertisement_count`
- `dhcpv6_reply_count`
- `runtime_status`
- `runtime_detail`

When the target interface does not exist for the time being (the tap of a guest is deleted when the guest stops or restarts, for example), the assignment becomes `draining` and `runtime_detail` says that the target interface is gone. Its routes, proxy NDP, RA and DHCPv6 are withdrawn, but this is not an error and does not affect readiness. When an interface of the same name appears again (after the guest restarts), the next reload brings the configuration back: the event for the new interface causes the reload, and the drift check every 10 seconds is the safety net. When a reload of managed networks leaves problems behind, it is tried again with a backoff from 5 seconds up to 1 minute until it succeeds.

### 8.2 Add an IPv6 assignment

`POST /api/ipv6-assignments`

Example body:

```json
{
  "parent_interface": "eno1",
  "target_interface": "tap100i0",
  "parent_prefix": "2402:db8:100::/48",
  "assigned_prefix": "2402:db8:100:1::/64",
  "remark": "vm-a ipv6"
}
```

Rules:

- Required: `parent_interface`, `target_interface`, `parent_prefix`
- `assigned_prefix` is the main field now
- The old fields still work: `address` + `prefix_len` can be sent instead, and the server fills in `assigned_prefix`
- `parent_prefix` must be a valid IPv6 CIDR
- `assigned_prefix` must be a valid IPv6 CIDR or an IPv6 address prefix from which one can be derived
- `parent_prefix` must exist on the chosen `parent_interface`
- `assigned_prefix` must be inside `parent_prefix`
- `assigned_prefix` cannot overlap an existing IPv6 assignment
- An `address` that already exists on the host is refused too
- A new rule has `enabled = true`

### 8.3 Update an IPv6 assignment

`PUT /api/ipv6-assignments`

`id` is required.

### 8.4 Delete an IPv6 assignment

`DELETE /api/ipv6-assignments?id=<assignment_id>`

## 9. Workers and runtime

### 9.1 List workers

`GET /api/workers`

Query parameters:

- `page`
- `page_size`

Notes:

- `page_size` is at most `1000`
- Without `page_size` all workers are returned
- The endpoint returns rule workers, range workers, shared site workers, the kernel worker and the egress_nat worker together
- The top-level `dataplane` and `plugins` return the full state and errors of reconcile, to see whether the desired state in the database has been applied to the runtime

### 9.2 Get the kernel runtime

`GET /api/kernel/runtime`

Purpose:

- shows whether the kernel dataplane is available
- shows the current attachments, entries, map fill, retries, self-healing and diagnostics of `tc` / `xdp`

Query parameters:

- `refresh=1`: skips the shared snapshot cache and refreshes the runtime view

The request header `Cache-Control: no-cache` has the same effect.

Advice for integrations:

- well suited to troubleshooting and visualization
- do not hard-code all fields as a stable contract

### 9.3 Dismiss a kernel runtime note

`POST /api/kernel/runtime/dismiss-note`

Purpose:

- lets the frontend or an external console hide a runtime note that has been seen
- only affects what the control plane shows and does not change dataplane rules or kernel maps

Example body:

```json
{
  "key": "attachment_issue|tc(active_entries=3)"
}
```

Response on success:

```json
{
  "dismissed_note_keys": [
    "attachment_issue|tc(active_entries=3)"
  ]
}
```

### 9.4 Kernel memory and eBPF CPU

`GET /api/kernel/memory`

Purpose:

- shows the kernel memory taken by the daemon's eBPF maps and programs; the card "Kernel Assignments" on the diagnostics page uses it
- when the kernel is already counting, shows the total running time and number of runs of these programs

The data comes from the file descriptors the daemon itself holds: for descriptors in `/proc/self/fd` whose link is `anon_inode:bpf-map` or `anon_inode:bpf-prog`, it reads `/proc/self/fdinfo/<fd>` (`memlock`, `map_id`/`prog_id`, key/value size, capacity, `run_time_ns`, `run_cnt`) and once the object information of the same descriptor (the name, the JIT length of a program). Several descriptors of one object count once, by id; BPF links are skipped. It is read only on request and the result is reused for 5 seconds; nothing is added to any eBPF program and no kernel statistics are turned on. Objects held by the plugin worker process are not included, nor are maps that only programs refer to and for which the daemon holds no descriptor. It works in read-only mode too.

The meaning of `memlock` depends on the kernel, and `accuracy` says which one applies on this host:

- `usage` (from kernel 6.4 on): what the map really uses (`map_mem_usage`); a preallocated hash map counts with its capacity, and an empty LPM trie is 0
- `footprint` (earlier kernels): from 5.11 to 6.3 it is the capacity at creation (key and value rounded up to 8 bytes, times `max_entries`, and times the number of CPUs for a per-CPU map), an estimate; before 5.11 it is the number of pages charged to the map

`memlock` of a program is the pages of the program structure and the translated instructions (`program_translated_bytes`); the JIT machine code counts separately, as `jited_len` rounded up to 4096 bytes (`program_jited_bytes`).

`cpu` has numbers only when the kernel is counting already: when `kernel.bpf_stats_enabled` is 1, `run_time_ns` and `run_count` are the sums over all programs of the daemon (tail calls count with the entry program) and `sampled_at_ns` is CLOCK_MONOTONIC at the time of reading, so the difference between two results gives the share of one core and the runs per second. When it is 0, only `"bpf_stats_enabled": false` is returned: with this sysctl on, every program run reads the clock twice more, and Veer does not turn it on for you. When the sysctl cannot be read there is no `cpu`.

Example response on success:

```json
{
  "kernel_release": "6.12.0-1-amd64",
  "accuracy": "usage",
  "total_bytes": 84775474,
  "map_count": 68,
  "map_bytes": 80237106,
  "program_count": 34,
  "program_bytes": 4538368,
  "program_translated_bytes": 2748416,
  "program_jited_bytes": 1789952,
  "scanned_fds": 149,
  "maps": [
    {"name": "flows_v4", "id": 812, "type": "Hash", "key_size": 20, "value_size": 104, "max_entries": 131072, "bytes": 25167584, "owner": "tc"},
    {"name": "reply_l2_cache_", "id": 828, "type": "LRUHash", "key_size": 20, "value_size": 12, "max_entries": 1, "bytes": 1128, "owner": "tc"}
  ],
  "cpu": {"bpf_stats_enabled": false}
}
```

The example was taken on kernel 6.12 with 3.9 GB of memory and the default configuration with only the TC engine and egress NAT (`maps` shows just the first two items). It matches `bpftool map show` map by map, and one read takes about 6 milliseconds. When `kernel.bpf_stats_enabled` is 1, `cpu` looks like `{"bpf_stats_enabled": true, "run_time_ns": 12357227, "run_count": 1507, "sampled_at_ns": 17047121588977}`.

- `maps` has all maps, from large to small by `bytes`; `owner` is `tc` or `xdp` for maps of the object that engine has loaded, and empty for other objects (the plugin pipeline, listeners and so on). When the engine is reconciling, the call does not wait and leaves out the owner this time
- Platforms without eBPF return `{}`
- CLI: `veer show kernel-memory`

### 9.5 Packet drops

`GET /api/diagnostics/drops`: the running watch so far, or the last one (kept until the daemon restarts).

`POST /api/diagnostics/drops`: starts a watch. Body: `{"seconds": 10}`, from 1 to 60; without it 10. It ends by itself.

`DELETE /api/diagnostics/drops`: ends the running watch now.

All three return the same view. See "Packet drops" in [KERNEL.md](KERNEL.md#packet-drops) for what a watch sees and what it does not.

```json
{
  "state": "finished",
  "seconds": 10,
  "elapsed_seconds": 10.0,
  "has_reasons": true,
  "has_packets": true,
  "packets": 14,
  "bytes": 1204,
  "handed_over": 0,
  "other_namespaces": 3,
  "not_recorded": 0,
  "entries_left_out": 0,
  "entries": [
    {
      "packets": 14, "bytes": 1204,
      "reason": "NO_SOCKET", "reason_code": 3, "function": "tcp_v4_rcv",
      "interface": "ppp0", "ifindex": 7, "protocol": "IPv4", "transport": "TCP",
      "example": {"length": 60, "source": "198.51.100.7", "source_port": 40112, "destination": "192.0.2.10", "destination_port": 23}
    }
  ],
  "cards": [{"interface": "eth0", "ifindex": 2, "rx_missed": 15, "rx_errors": 0, "tx_errors": 0}]
}
```

- `state`: `idle` (no watch since the start of the daemon; no other fields), `running` or `finished`. `error` takes the place of the counts when they could not be read
- `entries`: the most packets first, 200 at most (`entries_left_out` counts the others); `bytes` is the sum of the packet lengths. `packets` and `bytes` at the top are the sums over all of them
- `reason` is the kernel's name without `SKB_DROP_REASON_`, and empty for a number the kernel has no name for; `reason` and `reason_code` are missing when `has_reasons` is `false` (before Linux 5.17)
- `interface` is empty for an interface that is gone, and `ifindex` 0 for a packet without one. `example` is missing when `has_packets` is `false` (a kernel without type information); its addresses are there for IPv4 and IPv6, its ports for TCP and UDP
- `handed_over`: packets that went to the optional kernel module. `other_namespaces`: packets dropped in other network namespaces. `not_recorded`: packets the table had no room for (1024 different ones)
- `cards`: interfaces whose own counters went up during the watch
- Errors: `400` for `seconds` out of range, `409` when a watch is running, `500` when the kernel does not take the program
- It works in read-only mode. CLI: `veer drops [--seconds N] [--json]`

## 10. Statistics

### 10.1 Rule statistics

`GET /api/rules/stats`

Query parameters:

- `page`
- `page_size` (20 by default, at most `5000`; a larger value counts as the maximum; the same in 10.2 and 10.3)
- `sort_key`
- `sort_asc`

`sort_key` can be:

- `rule_id`
- `remark`
- `current_conns`
- `total_conns`
- `rejected_conns`
- `speed_in`
- `speed_out`
- `bytes_in`
- `bytes_out`

### 10.2 Range statistics

`GET /api/ranges/stats`

The query parameters are those of `GET /api/rules/stats`:

- `page`
- `page_size`
- `sort_key`
- `sort_asc`

`sort_key` can be:

- `range_id`
- `remark`
- `current_conns`
- `total_conns`
- `rejected_conns`
- `speed_in`
- `speed_out`
- `bytes_in`
- `bytes_out`

### 10.3 Egress NAT statistics

`GET /api/egress-nats/stats`

The query parameters are those of `GET /api/rules/stats`:

- `page`
- `page_size`
- `sort_key`
- `sort_asc`

`sort_key` can be:

- `egress_nat_id`
- `parent_interface`
- `child_interface`
- `out_interface`
- `out_source_ip`
- `protocol`
- `nat_type`
- `current_conns`
- `total_conns`
- `speed_in`
- `speed_out`
- `bytes_in`
- `bytes_out`

The items also have metadata of the egress NAT, for example:

- `parent_interface`
- `child_interface`
- `out_interface`
- `out_source_ip`
- `protocol`
- `nat_type`

Exit targets declared by plugins (`egress_target_plans`, such as the exits of `vpn_core`) are in the list as well, sorted and paged together with egress NAT. Traffic that matched an egress NAT and was then steered to an exit target counts only for the target and not for that egress NAT. Items of targets have these additional fields (an ordinary egress NAT does not):

- `egress_id`: the number of the target
- `plugin_id`: the plugin that declared it
- `remark`: the remark of the target, left out when there is none

`egress_nat_id` of a target is its kernel rule ID (`0xFFFF0000 | egress_id`, the `rule_id` of `GET /api/egress-targets`); `parent_interface`, `child_interface`, `protocol` and `nat_type` are empty, because they depend on the egress NAT that each flow matched.

```json
{
  "egress_nat_id": 4294965761,
  "active_conns": 30,
  "total_conns": 1840,
  "bytes_in": 734003200,
  "bytes_out": 8589934592,
  "speed_in": 1572864,
  "speed_out": 20971520,
  "nat_table_size": 12,
  "parent_interface": "",
  "child_interface": "",
  "out_interface": "veervpn1",
  "out_source_ip": "",
  "protocol": "",
  "nat_type": "",
  "egress_id": 64001,
  "plugin_id": "vpn_core",
  "remark": "VPN exit-hk"
}
```

### 10.4 Site statistics

`GET /api/sites/stats`

Notes:

- returns an array
- is not paged

### 10.5 Current connections

`GET /api/stats/current-conns`

Example response:

```json
{
  "rules": [
    {
      "rule_id": 1,
      "current_conns": 2
    }
  ],
  "ranges": [
    {
      "range_id": 1,
      "current_conns": 3
    }
  ],
  "sites": [
    {
      "site_id": 1,
      "current_conns": 1
    }
  ],
  "egress_nats": [
    {
      "egress_nat_id": 1,
      "current_conns": 4
    },
    {
      "egress_nat_id": 4294965761,
      "current_conns": 42,
      "egress_id": 64001
    }
  ]
}
```

Items with `egress_id` are exit targets of plugins, with the same `egress_nat_id` as in 10.3 (the kernel rule ID of the target); the number is the sum of its TCP connections, UDP and ICMP sessions.

Purpose:

- gets live connection counts on demand
- avoids fetching the whole statistics table again each time

## 11. Device table

The device table records the devices on the LAN by MAC address, and counts, limits and blocks them one by one in the TC dataplane; it concerns the traffic that goes to the Internet through the router, IPv4 through egress NAT and IPv6. Counters, speed limits and blocking need `device_table: true` in the configuration (read at start); the list, deleting records and the cleanup do not. The design, scope and limits are in [DEVICES.md](DEVICES.md). Reads work in read-only mode, writes return 423. Errors are `{"error": "..."}` as in the other endpoints.

### 11.1 List devices

`GET /api/devices`, `GET /api/devices?connections=1`

```json
{
  "enabled": true,
  "capacity": 4095,
  "sampled_at_ms": 1797133267123,
  "connections_sampled_at_ms": 1797133265010,
  "devices": [
    {
      "mac": "aa:bb:cc:dd:ee:ff",
      "interface": "br-lan",
      "port": "lan2",
      "addresses": ["192.168.1.50", "2001:db8:1::1234", "fe80::a8bb:ccff:fedd:eeff"],
      "online": true,
      "name": "Office printer",
      "hostname": "printer",
      "lease": { "interface": "br-lan", "address": "192.168.1.50", "expires_at": "2026-12-14T03:41:07Z" },
      "reservation": { "interface": "br-lan", "address": "192.168.1.50", "remark": "Printer" },
      "sources": ["table", "neighbour", "lease", "reservation"],
      "upload_bytes": 18234112,
      "download_bytes": 902113280,
      "upload_packets": 91200,
      "download_packets": 640100,
      "upload_dropped": 0,
      "download_dropped": 312,
      "upload_kbps": 0,
      "download_kbps": 10000,
      "blocked": false,
      "connections": 37,
      "first_seen": "2026-12-13T02:10:00Z",
      "last_seen": "2026-12-13T03:41:07Z",
      "removable": false
    }
  ],
  "cleanup": { "auto_cleanup_days": 30, "removable": 12 },
  "pacing": { "available": true, "upload": true, "download": false }
}
```

- The list merges four sources and is sorted by MAC: the device table (when enabled) or the devices stored in the database, the neighbour tables of the LAN interfaces, leases the DHCPv4 server has acknowledged and that have not expired, and the DHCPv4 reservations of managed networks. LAN interfaces are the ingress interfaces of egress NAT plus the bridges with DHCPv4 enabled. The rules for merging are in section 6 of [DEVICES.md](DEVICES.md).
- `sources` lists where the device comes from, always in the order `table`, `neighbour`, `lease`, `reservation`.
- `interface` and `addresses` come from the current neighbour table and are empty when the device is offline. `addresses` has IPv4 first and IPv6 after it, each sorted by address. `online` means that the device is in the neighbour table of a LAN interface.
- `port` is the member port on which the bridge learned the device, when `interface` is a bridge; it is an empty string when the interface is not a bridge or nothing was learned.
- `name` is the name the device was given (11.7), or an empty string.
- `hostname` is the host name the device sent in its DHCPv4 request (option 12), or an empty string.
- `lease` is the device's DHCPv4 lease (`interface` is the bridge of the DHCPv4 server) and `reservation` its reserved address; the fields are left out when there is none.
- Devices that are not in the device table have counters of 0 and no policy, and `first_seen` and `last_seen` are empty strings. With the device table on, devices in the neighbour table of a LAN interface are still registered in it; devices that appear only in leases or reservations are not.
- Listing first has the kernel confirm neighbours on the LAN interfaces that are out of date (STALE), at most once in 30 seconds for the whole process (the API and `devices.list` of plugins together).
- The counters are totals: the base stored in the database plus the numbers in the dataplane of this run. Bytes are IP bytes on the wire (IPv4 and IPv6 together) and packets are packets on the wire (a large GSO packet counts by segments); `*_dropped` are packets dropped by a block or over the limit.
- `upload_kbps` and `download_kbps` being 0 means no limit.
- `last_seen` is the last time the device was seen in a neighbour event, or its counters were found to have moved.
- With the device table off, `enabled` is `false` and `devices` still lists all devices after merging: those stored in the database have the counters and policy saved last, and the others have counters of 0. Earlier versions listed only the devices stored in the database here.
- `sampled_at_ms` is the time these counters were read, in Unix milliseconds (0 when the device table is off). To compute a rate, divide the difference of the counters of two lists by the difference of their `sampled_at_ms`; do not use the time the client received the response.
- `removable` says whether the record of this device can be deleted (11.4): it has a record, is offline, and has no speed limit, block or fixed IP. `cleanup` at the top level of the list is `{"auto_cleanup_days": 30, "removable": 12}`: the number of days set for the automatic cleanup and the number of devices that can be deleted now.
- `pacing` (only with the device table on): `available` says whether the dataplane can pace the speed limits (Linux 5.18 or later), `upload` and `download` whether that direction is paced now: a packet over the limit then waits in fq on the interface it leaves by instead of being dropped. A direction is paced when every interface it leaves by has fq (section 3.6 of [DEVICES.md](DEVICES.md)).
- With `connections=1` (or `true`), every device in the device table has `connections`: the active connections that belong to it in the IPv4 flow table of the TC engine, counted like the current connections of egress NAT (a TCP connection, a UDP 5-tuple and an ICMP echo identifier each count 1). Devices that are not in the device table do not have the field. `connections_sampled_at_ms` is when these connections were counted: the result is reused for 5 seconds, and requests that come at the same time share one scan. Both fields are left out when the device table is off or the dataplane has no TC engine. Without this parameter the flow table is not scanned. Connections of the XDP engine are not counted.
- With the handshake times on (config `tcp_latency`), every device in the device table has `tcp_latency`: `{"samples", "late", "median_us", "p90_us"}` of its own connections, as in `GET /api/dataplane/latency`.

### 11.2 Set the policy of a device

`PUT /api/devices/{device}/policy`

`{device}` is a MAC address (`aa:bb:cc:dd:ee:ff`, upper or lower case, also with `-` as the separator) or an IP address, which is resolved to a MAC with the current neighbour table of the LAN interfaces; the policy is stored for the MAC.

```json
{ "upload_kbps": 0, "download_kbps": 10000, "blocked": false }
```

It replaces the policy as a whole: fields left out are 0 or `false`. Rates are in kbit/s, from 0 to 10000000. It takes effect at once, and the next packet of an existing connection is handled by the new policy. On success it returns 200 and the object of the device (as in 11.1, with the same merged fields).

When `blocked` changes from `false` to `true`, the device's connections are also evicted after the flag has been written (its addresses come from the neighbour table, as with `client_mac` of `POST /api/dataplane/flows/evict`), so old connections do not go on after the block is lifted. The response then has `evicted`: the number of flow table entries deleted. Blocking a device that is already blocked, changing only the speed limit and lifting the block evict nothing and have no such field. A failed eviction is only logged; the request still succeeds and the block still works. See 8.2 of [DEVICES.md](DEVICES.md).

| Status | Case |
|---|---|
| 400 | The MAC or IP is malformed, a rate is out of range, the MAC is not a unicast address, or the body is not a JSON object |
| 404 | The IP is not in the neighbour table of any LAN interface |
| 409 | The device table is not enabled |
| 507 | The device table is full and every device has a policy |

### 11.3 Clear the policy of a device

`DELETE /api/devices/{device}/policy`

Clears the device's speed limit and block and keeps the device and its counters. On success it returns 200 and the object of the device. `{device}` is as in 11.2; it returns 404 when the device is not in the table and 409 when the device table is not enabled.

### 11.4 Delete the record of a device

`DELETE /api/devices/{mac}`

Deletes the record of a device: its row in the database (policy, totals, first and last time seen) and, with the device table on, the device in memory and its entry in the eBPF map. When it comes online again it is registered anew with counters from 0; its DHCPv4 lease is not touched, and it stays in the list until the lease expires. It works with the device table off too and then deletes the row in the database.

A device can be deleted only when all of these hold: it has a record (`table` in `sources`), it is offline, it has no speed limit or block, and it has no DHCPv4 reservation. `{mac}` accepts only a MAC address (in the formats of 11.2), not an IP address.

On success it returns 200: `{"removed": ["aa:bb:cc:dd:ee:ff"], "count": 1}`.

| Status | Case |
|---|---|
| 400 | The MAC is malformed or not a unicast address, or an IP address was given |
| 404 | There is no record of this device |
| 409 | The device is online, has a speed limit or a block, or has a reservation. The error says which |

Other methods on `/api/devices/{mac}` return 405.

### 11.5 Clean up offline devices

`POST /api/devices/cleanup`

The body can be left out, or be `{"offline_days": 7}` (0 to 3650). Deletes all devices that can be deleted (the conditions of 11.4); with `offline_days` above 0, only those last seen (`last_seen`, or `first_seen` when there is none) more than that many days ago. Returns 200 and `{"removed": [...], "count": n}`. An invalid `offline_days` or a body that is not a JSON object returns 400.

### 11.6 Settings of the automatic cleanup

`GET /api/devices/settings` returns `{"auto_cleanup_days": 30}`; the body of `PUT /api/devices/settings` is the same, with the field required, an integer from 0 to 3650, and the response is the stored value.

Every hour (the first time 10 minutes after it starts) the daemon deletes the records of devices that have been offline for more than that many days, under the conditions of 11.5. The default is 30 days, and 0 turns it off. Read-only mode does not affect the automatic cleanup. See section 9 of [DEVICES.md](DEVICES.md).

### 11.7 Name a device

`PUT /api/devices/{mac}/name`

```json
{ "name": "Office printer" }
```

Gives a device on the list a name, stored by MAC address: it needs no record, works with the device table off, and stays when the record is deleted. `name` is required, at most 64 characters without control characters; spaces around it are removed, and an empty string takes the name back. `{mac}` accepts only a MAC address (in the formats of 11.2). On success it returns 200 and the object of the device. See section 10 of [DEVICES.md](DEVICES.md).

| Status | Case |
|---|---|
| 400 | The MAC is malformed or not a unicast address, an IP address was given, or the name is missing, too long or has control characters |
| 404 | The device is not on the list |

## 12. Settings

What the Settings page of the WebUI uses. Refusals have an `error` text and, where the reason is known, a `code`. Every route takes the API Key or a session; backups with keys need nothing more. A [read-only key](#read-only-keys) reads 12.1 and the status of the certificate, and nothing else here.

### 12.1 Version and host

`GET /api/settings/system` returns the version, `release` (whether it is a tagged release), the commit, the platform, the edition (empty for the full one), the host name and kernel, the state of the [kernel extension](KERNEL.md) (`kernel_helper`), the binary kept by the last upgrade (`rollback`: `present`, `bytes`, `saved_at`), `install_dir`, `service_manager` (`systemd`, `openrc` or empty) and `started_at`.

### 12.2 Certificate of the panel

`GET /api/settings/certificate`

```json
{
  "enabled": true,
  "origin": "generated",
  "path": "/opt/veer/tls/panel.crt",
  "certificate": {
    "sha256": "AB:CD:...",
    "common_name": "router",
    "self_signed": true,
    "dns_names": ["localhost", "router"],
    "ip_addresses": ["127.0.0.1", "192.0.2.10"],
    "not_before": "2026-12-06T08:00:00Z",
    "not_after": "2036-12-03T08:00:00Z",
    "key_type": "ECDSA P-384",
    "chain_length": 1,
    "warnings": []
  }
}
```

- With `web_tls` off there is only `"enabled": false`, and changes return `409` with `code: tls_off`.
- `origin`: `generated` (made by Veer), `uploaded` (through this API) or `files` (the files named in the configuration).
- `warnings`: `expired`, `not_yet_valid`, `expires_soon` (30 days), `p256_key`, `p256_issuer`, `chain_order`.
- `GET .../download` returns the certificate without its key as a `.crt` file in PEM.
- `POST .../check` and `POST .../upload` take `{"certificate": "<PEM chain>", "private_key": "<PEM>"}`, at most 256 KiB each. `check` changes nothing and also returns `covers_host` (whether the certificate covers the `host` of this request) and `current` (whether it is the one in use). A pair that cannot be used returns `422` with a `code`: `certificate_pem`, `key_pem`, `key_encrypted`, `key_unsupported`, `key_mismatch`, `switched`, `expired`, `not_yet_valid`, `not_for_servers`, `no_names`, `too_large` or `invalid`.
- `POST .../self-signed` goes back to the self-signed certificate; with `{"renew": true}` it is made again, with a new fingerprint.
- Changes are used from the next connection on, without a restart.

### 12.3 Back up

`POST /api/settings/backup/export` with `{"include_secrets": false}` makes a backup (see [Backup and restore](README.md#backup-and-restore)) and returns `id`, `name`, `bytes`, `sha256`, `includes_secrets` and the `url` to download it from. The file is deleted after 10 minutes, and when another one is made. Exporting works in read-only mode too.

```bash
curl -X POST "https://192.0.2.10:8080/api/settings/backup/export" \
  -H "Authorization: Bearer your-token-here" \
  -H "Content-Type: application/json" \
  -d '{"include_secrets": false}'
```

### 12.4 Restore

1. `POST /api/settings/backup/upload?name=<file name>` with the file as the body (`application/gzip`). It is unpacked, every digest is checked, and the answer has a `candidate`: where and when it was made, `counts` now and in the backup, the `plugins` compared with those installed, `panel_access` and `warnings` (`newer_version`, `other_host`, `lost_secrets`, `config`). Nothing is changed yet. It is kept for 30 minutes; `DELETE` on the same path drops it. `panel_access.available` says whether the panel's own settings can come along. If so, `bind`, `port` and `https` are where the panel will be, `address_here` whether this host has that address now, and `certificate_missing` whether it will use a self-signed certificate instead. If not, `error` says why; `code` is `lockout` (whoever asks could not get in any more) or `port_in_use`, with the setting in `field`.
2. `POST /api/settings/backup/restore` with `{"id": "<candidate id>", "panel_access": false}` refuses panel settings like that too, saves the present state, makes the restore wait for the next start and restarts the service. It returns `id`, `safety_backup` and `restarting`; `restarting` is `false` when no service manager would start Veer again, and then you have to restart it.
3. Poll `GET /readyz`, then `GET /api/settings/backup` until `last_restore.id` is that id. `last_restore.outcome` is `applied`, `failed` (nothing was changed) or `rolled_back` (Veer did not come up, and the previous state is back); `last_restore.error` is the reason.

`GET /api/settings/backup` also has `pending` (a restore waits; `DELETE /api/settings/backup/restore` cancels it), `saved` (the states saved before earlier restores) and `upload_max_bytes`. `POST /api/settings/backup/saved/{name}/open` makes a saved state the candidate, `.../download` returns a `url` like an export, and `DELETE` deletes it.

Codes: `busy`, `restarting`, `pending`, `no_candidate`, `other_candidate` (someone uploaded another one meanwhile), `invalid_backup`, `too_large`, `upload_failed`, `lockout`, `port_in_use`.

### 12.5 config.json

`GET /api/settings/config` lists the settings of `config.json` the panel may change, with what the file says and what the running Veer uses. Keys and their hashes are never part of it; `api_key` and the files named in the configuration are changed elsewhere (`veer token`, the certificate above).

```json
{
  "revision": "a1b2c3d4e5f60718",
  "restart": { "available": true, "hot": true, "requested": false, "restore_pending": false },
  "pending_restart": ["web_port"],
  "fields": [
    { "key": "web_port", "section": "access", "type": "int", "apply": "restart", "value": 9443, "default": 8080, "set": true, "pending": true, "min": 1, "max": 65535 },
    { "key": "kernel_flows_map_limit", "section": "dataplane", "type": "int", "apply": "restart", "value": 0, "default": 0, "set": false, "pending": false, "min": 0, "max": 16777216, "auto": true, "auto_value": 131072 }
  ]
}
```

- `section`: `access`, `dataplane` or `plugins`. `type`: `bool`, `int`, `choice` (one of `choices`), `address`, `words` (a list of names), `networks` (addresses or CIDRs) or `subset` (some of `choices`). `experimental_features` and `plugins_resource_limits` are listed one member at a time, as `experimental_features.<name>`.
- `value` is what the file says, or the default when it says nothing (`set: false`). `int` settings with `auto: true` take `0` for "let Veer choose".
- `auto_value` is what leaving a setting to Veer comes to on this host now: for the `auto: true` settings, and for `default_engine` (`kernel`, or `userspace` while the kernel dataplane is unavailable). The map sizes and the TCP idle timeout are those of the running kernel dataplane, which change with the rules and the connections; with no engine loaded, or while the running Veer still uses a number of its own, they are what a start begins with. It is given whatever `value` is, and left out when it is not known.
- `apply: live` settings (`web_session_idle_minutes`, `web_session_max_hours`, `tags`, `managed_network_auto_repair`) are used at once. The others wait for the next start: `pending` says that the file and the running Veer differ, and `pending_restart` lists them all.
- `locked: true` (`web_ui_enabled`) is shown, never changed here; `available: false` marks a setting this edition does not have.

`PUT /api/settings/config` with `{"revision": "<from GET>", "changes": {"web_port": 9443, "tags": ["edge"], "max_workers": null}}` changes those members of the file and nothing else: other members, their order and unknown members stay as they are. `null` removes a member, which gives its default. The whole file is loaded as Veer would load it before it is written, at mode `0600`; the answer is the new state, like `GET`. `POST .../check` takes the same body and writes nothing. In read-only mode both return `423`.

Refusals have `code` and, for one setting, `field`:

| Status | `code` | Meaning |
| --- | --- | --- |
| `409` | `changed` | The file changed since `revision`: read it again |
| `400` | `unknown_field`, `no_change` | A setting this API does not change, or no change at all |
| `403` | `locked` | `web_ui_enabled` |
| `409` | `unavailable` | Not in this edition |
| `422` | `invalid_value`, `invalid_config` | A value out of range, or a file Veer would not load (for example `kernel_nat_port_min` above `kernel_nat_port_max`) |
| `422` | `port_in_use` | The panel could not listen on the new `web_port`, or on the new `web_bind` with its present port: something else on this host already does |
| `422` | `certificate_unreadable` | `web_tls` would be turned on, but the files of `web_tls_cert_file` and `web_tls_key_file` are missing or no pair |
| `409` | `lockout` | The change would turn the request's own way in away: its sign-in method, a system account under the new groups or root setting, the proxy it comes through, HTTPS for a system account from another host, or a panel that would listen only on this host for a request from another one. The local socket (`veer api`) is never refused |

`POST /api/settings/restart` restarts Veer to apply what waits: a hot restart (`kind: hot`, forwarding keeps running) where one is possible, else the service restarts (`cold`). It needs a service manager (`409` `no_service_manager` without one). Then poll `GET /readyz`. A staged restore is applied by the same restart.

### 12.6 Read-only keys

What these keys may do is described under [Read-only keys](#read-only-keys). Managing them takes the API Key, a session or the local socket.

- `GET /api/settings/read-only-keys` returns `{"keys": [{"id": "3f9a1c02be77", "name": "prometheus", "created_at": "2026-12-23T08:00:00Z"}], "max": 64}`.
- `POST /api/settings/read-only-keys` with `{"name": "prometheus"}` makes a key and returns its `id`, `name`, `created_at` and, this one time, the `key`.
- `DELETE /api/settings/read-only-keys/{id}` revokes one key and returns the list that is left.

| Status | `code` | Meaning |
| --- | --- | --- |
| `400` | `key_name_invalid` | The name is empty, longer than 64 characters or holds control characters |
| `409` | `key_name_taken`, `key_limit` | There is a key with this name, or there are 64 keys already |
| `404` | `key_not_found` | No key has this id; someone else may have revoked it |
| `423` | `read_only` | Read-only mode is on |
| `500` | `keys_unusable` | `auth/read-only-keys.json` cannot be used, and no read-only key works; the error says why |
| `500` | `failed` | the change could not be written, and the keys are as before; the error says why |
| `501` | `no_network_api` | This edition serves the API on the local socket only and has no use for keys |

## Advice for integrations

- The system above should store the mapping between its own resource IDs and the `id` of Veer's objects
- After a write has succeeded, do not assume at once that the runtime has switched completely; query the list or `workers` again
- If you depend on the real source addresses of clients, check the return route before enabling `transparent`
- For full NAT that is not transparent, with several addresses of the same family on the exit interface, pass `out_source_ip` or `backend_source_ip` explicitly
- If you consume `kernel/runtime`, parse the JSON loosely

## curl examples

### Add a rule

```bash
curl -X POST "http://127.0.0.1:8080/api/rules" \
  -H "Authorization: Bearer your-token-here" \
  -H "Content-Type: application/json" \
  -d '{
    "in_interface": "eth0",
    "in_ip": "203.0.113.10",
    "in_port": 2222,
    "out_interface": "vmbr0",
    "out_ip": "198.51.100.10",
    "out_port": 22,
    "protocol": "tcp",
    "remark": "vm-a ssh"
  }'
```

### Add egress NAT

```bash
curl -X POST "http://127.0.0.1:8080/api/egress-nats" \
  -H "Authorization: Bearer your-token-here" \
  -H "Content-Type: application/json" \
  -d '{
    "parent_interface": "vmbr0",
    "child_interface": "tap100i0",
    "out_interface": "eno1",
    "out_source_ip": "203.0.113.10",
    "protocol": "tcp+udp+icmp",
    "nat_type": "symmetric"
  }'
```

### Add a managed network

```bash
curl -X POST "http://127.0.0.1:8080/api/managed-networks" \
  -H "Authorization: Bearer your-token-here" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "vmbr",
    "bridge_mode": "existing",
    "bridge": "vmbr0",
    "uplink_interface": "eno1",
    "ipv4_enabled": true,
    "ipv4_cidr": "192.168.4.1/24",
    "ipv4_pool_start": "192.168.4.2",
    "ipv4_pool_end": "192.168.4.254",
    "ipv6_enabled": true,
    "ipv6_parent_interface": "eno1",
    "ipv6_parent_prefix": "2402:db8:1::/64",
    "ipv6_assignment_mode": "single_128",
    "auto_egress_nat": true
  }'
```

### Query the kernel runtime

```bash
curl "http://127.0.0.1:8080/api/kernel/runtime" \
  -H "Authorization: Bearer your-token-here"
```
