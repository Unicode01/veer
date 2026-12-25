# RIIR inventory: HTTP API and web serving contracts

Scope: everything the Go daemon exposes over its management HTTP(S) port —
routes, request/response JSON, status codes, authentication, TLS, static
WebUI serving — written so a Rust replacement can be byte-compatible enough
for the unchanged WebUI (`internal/app/web`) and the black-box tests.

Sources: the Go code is authoritative; `docs/API.md` (Chinese) was used as a
map and every claim below was re-checked against code. Citations are
`path:line` relative to the repo root (`internal/app/` is abbreviated `app/`
where unambiguous). Items marked **UNSURE** were not fully verified.

Out of scope here (covered by other inventories): DB schema details, the
plugin catalog / SDK-contract object model in depth, kernel runtime field
semantics, config parsing beyond the web keys.

---

## 1. Server, listener, protocols

### 1.1 Startup and listen address

| Item | Contract | Source |
| --- | --- | --- |
| Listen address | `net.JoinHostPort(normalizeWebBind(web_bind), web_port)`; `web_port` 0 → 8080; empty `web_bind` → `127.0.0.1`; `[v6]` brackets stripped | `app/api.go:603`, `app/config.go:237`, `app/config.go:` (loadConfig sets 8080) |
| Socket | plain `net.Listen("tcp", addr)`; no SO_REUSEPORT, no fd hand-off. Bind failure → `log.Fatalf("start api: %v")` | `app/api.go:147`, `app/run.go:186-189` |
| When | after initial dataplane reconcile and plugin reconcile; `pm.setReady(true)` only after the listener is up | `app/run.go:172-191` |
| Plain-HTTP warning | if `web_tls` off and bind is not loopback/`localhost`: log `SECURITY WARNING: management API <addr> is exposed over plaintext HTTP; set web_tls to true, restrict it to a trusted network, or place it behind TLS` | `app/api.go:137-139`, `app/api.go:615-628` |
| Listening log | `web server listening on <addr> over HTTPS (certificate sha256 <FP>); plain HTTP only from this host` or `web server listening on <addr>` | `app/api.go:162-166` |
| Shutdown | on SIGINT/SIGTERM: `Shutdown` with 15 s timeout; connections that never sent a request are force-closed every 50 ms (hot-restart latency fix); on timeout `Close()` | `app/run.go:18`, `app/run.go:196-206`, `app/api_listener.go:47-76` |

**UNSURE**: how a hot restart sequences the old and new listener (no fd
passing is visible in `startAPI`; the new process presumably binds after the
old one released the port).

### 1.2 http.Server parameters

| Parameter | Value | Source |
| --- | --- | --- |
| ReadHeaderTimeout | 10 s | `app/api.go:25` |
| ReadTimeout | 30 s | `app/api.go:26` |
| WriteTimeout | 30 s (also bounds `/debug/pprof/profile?seconds=`; responses of handlers that run a synchronous reconcile longer than this are lost) | `app/api.go:27` |
| IdleTimeout | 120 s | `app/api.go:28` |
| MaxHeaderBytes | 1 MiB (Go answers `431` above it) | `app/api.go:29` |
| Protocols | HTTP/1.1 on plain; HTTPS via `ServeTLS` with Go defaults → ALPN `h2` + `http/1.1` (HTTP/2 enabled on TLS only; no h2c) | `app/api_listener.go:156-162` |
| TLS | `MinVersion: TLS1.2`, Go default cipher suites/curves | `app/api_tls.go:85` |
| Compression | **none** — no gzip/deflate anywhere in the HTTP path (gzip only used for plugin packages) | grep `gzip` in `app/*.go` |

### 1.3 `web_tls` protocol split on one port

With `web_tls: true` (`Config.WebTLSEnabled`, default off: `app/config.go:282`)
both protocols share the port (`app/api_listener.go:142-164`,
`app/api_listener.go:166-282`):

- Accept loop hands each conn to a goroutine that peeks 1 byte with a 10 s
  read deadline (`apiProtocolPeekWait`). Peek error/timeout → close.
- First byte `0x16` → TLS server; anything else → plain server. The peeked
  byte is replayed.
- Two `http.Server`s with identical parameters; the plain one wraps the
  handler in the **plain-HTTP guard** (below).

With `web_tls` off: a single plain `http.Server`, no guard; every client is
served over plain HTTP.

### 1.4 Plain-HTTP guard (only when `web_tls` is on)

`app/api_listener.go:284-424`, relay detection `app/panel_relay.go:21-98`.

A plain request is **served** only if all hold:

1. It is local: remote IP is loopback, or equals the connection's local
   address (client on this host dialing one of the host's own IPs)
   (`apiPlainRequestIsLocal`, `:286-296`).
2. If it carries any of `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`,
   `X-Forwarded-Host`, `X-Real-Ip`, the proxy must claim HTTPS: first
   comma-element of the first `X-Forwarded-Proto` == `https`, else
   `proto=` of the first element of `Forwarded` (`:316-345`). Exception:
   `/healthz`, `/readyz` are served even when relayed over HTTP (`:312`).
3. No enabled TCP rule / port range forwards to the panel port on a local
   address (`panelRelayForward`); while one exists, every plain request
   except `/healthz`/`/readyz` is refused (`:359-363`,
   `app/panel_relay.go:21-90`).

Refusal response (`:367-391`): `Cache-Control: no-store`; for GET/HEAD a
**308** redirect to `https://<Host><RequestURI>` if the panel certificate
`VerifyHostname`s the Host's hostname, else to
`https://<local-ip>:<port><uri>` unless the local IP is loopback/unspecified;
otherwise `400` JSON `{"error":"this panel accepts remote requests over HTTPS only"}`.
Refusals are logged at most once a minute:
`web server: plain HTTP <METHOD> <path> from <remote> refused (<reason>); the panel serves remote clients over HTTPS only`.
The guard is *outside* the security-header middleware, so refusals carry no
security headers.

Note: a trusted reverse proxy on another host must therefore speak HTTPS to
the panel when `web_tls` is on (trusted-proxy logic is not consulted by the
guard).

### 1.5 Certificates

`app/api_tls.go`.

| Item | Contract | Source |
| --- | --- | --- |
| Configured cert | `web_tls_cert_file` + `web_tls_key_file`, relative paths resolved against the working dir (install dir). Loaded at startup (error → `start api: web TLS: ...` fatal). Served via `GetCertificate`; on a handshake ≥30 s after the last check, re-stat both files (size+mtime stamp) and reload if changed; reload failure keeps the old pair and logs `web TLS: reload <f>: <err>; keeping the previous certificate`; success logs `web TLS: reloaded <f> (sha256 <FP>)` | `:84-96`, `:321-394` |
| Self-signed files | `tls/panel.crt` (0644), `tls/panel.key` (0600), dir `tls/` 0700, under the working dir; written atomically (temp + rename), key first | `:31-38`, `:140-189` |
| Reuse | existing pair reused while `NotBefore <= now < NotAfter`; replaced when expired, unreadable or unparsable (logged; fingerprint changes) | `:119-138` |
| Generation | ECDSA P-256 (Rust since 2026-12: P-384 with SHA-384, existing P-256 pairs kept and logged; key exchange X25519MLKEM768 or P-384 only, `api_tls/kx.rs`); serial random 128-bit; Subject `CN="Veer panel"` + `" <dns[1]>"` when a hostname exists, `O=Veer`; NotBefore now−1h; NotAfter now+10y (`10*365*24h`); KeyUsage DigitalSignature; EKU ServerAuth; BasicConstraintsValid (not CA). PEM types `CERTIFICATE` and `EC PRIVATE KEY` (SEC1) | `:247-282` |
| SANs | DNS: `localhost`, `os.Hostname()`, `web_bind` if it is a name. IP: 127.0.0.1, ::1, `web_bind` if an IP, every interface address except unspecified/multicast/link-local; deduplicated, lower-cased, trailing dot stripped | `:198-245` |
| Fingerprint | SHA-256 of leaf DER, upper-case hex pairs joined by `:` | `:286-296` |
| Creation log | `web TLS: created a self-signed certificate <path> (sha256 <FP>)` | `:103-105` |
| CLI | `veer tls fingerprint` / `veer tls regenerate` (`app/tls_cli.go:14-158`) — not HTTP, listed for completeness | |

---

## 2. Handler chain and global response conventions

### 2.1 Chain order (outermost first)

```
[plain-HTTP guard, TLS mode only]           app/api_listener.go:367
securityHeadersMiddleware                    app/api.go:630
webAuth.middleware (identifies caller)       app/web_auth.go:614
pluginInstallationPolicyMiddleware           app/api_plugin_install_policy.go:22
http.ServeMux (Go 1.22+ semantics, go 1.26) app/api.go:177, go.mod
  per-route authMiddleware / pluginAdminMiddleware / authStaticMiddleware
```
Assembled at `app/api.go:600`.

### 2.2 Security headers (every response that passes the chain)

`app/api.go:630-642`:

```
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
X-Permitted-Cross-Domain-Policies: none
Referrer-Policy: no-referrer
Cross-Origin-Resource-Policy: same-origin
Cross-Origin-Opener-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=()
Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'
```
`'unsafe-inline'` is required: `index.html:8` has an inline `<script>`.
No HSTS header is sent.

### 2.3 Cache / content-type headers

| Where | Headers | Source |
| --- | --- | --- |
| `authMiddleware` routes (most `/api/*`, `/metrics`, pprof) | `Cache-Control: no-store`, `Content-Type: application/json` set **before** the handler (handlers may override) | `app/api.go:790-800` |
| `/api/plugins/...` subtree (`authStaticMiddleware`) | **no** Cache-Control / Content-Type preset; JSON handlers set `Content-Type` via `writeJSON`; plugin assets add `Cache-Control: no-store` | `app/api.go:834-842`, `app/plugin_assets.go:123` |
| `/healthz`, `/readyz`, `/api/auth/*`, 401, 429, web-auth 403 | `Cache-Control: no-store` | `app/api.go:185,193,777,783`, `app/web_auth.go:681`, `app/web_auth_api.go:139,148,282` |
| Static UI (`/` handler) | `Cache-Control: no-store, no-cache, must-revalidate`, `Pragma: no-cache`, `Expires: 0` (also on its 404s) | `app/api.go:234-236` |
| `/metrics` | `Content-Type: text/plain; version=0.0.4; charset=utf-8` | `app/api_plugin_metrics.go:26` |

### 2.4 JSON encoding (Go `encoding/json` quirks the Rust side must mimic)

`writeJSON` (`app/api.go:2366-2370`): sets `Content-Type: application/json`
(no charset), writes the status, `json.NewEncoder(w).Encode(v)`:

- Body ends with a single `\n`.
- HTML escaping: `<` `>` `&` → `<` `>` `&`; U+2028/U+2029 escaped.
- Struct fields in declaration order; embedded structs flattened
  (`RuleStatus{Rule,...}` etc.); `map[...]` keys sorted (e.g. `/readyz`,
  `/api/plugin-admin/status` keys come out alphabetically).
- `nil` slices/maps → `null`; handlers explicitly substitute `[]` where noted
  below. `omitempty` drops `""`, `0`, `false`, nil, empty slices/maps;
  `omitzero` drops zero `time.Time` (recent change, commit 359ce54).
- `time.Time` → RFC 3339 with nanoseconds trimmed (`RFC3339Nano`), in the
  value's location: session times are `.UTC()` (`Z`); reconcile timestamps
  are pre-formatted UTC strings (`app/controlplane_reconcile.go:240-245`);
  **UNSURE** whether kernel-runtime / managed-network reload times carry the
  host's local offset (they come from `time.Now()`).
- `json.RawMessage` fields are emitted verbatim (plugin record `data`,
  audit `details`).
- Encoding errors after `WriteHeader` are ignored (partial body possible).

### 2.5 Request decoding

`decodeJSONRequestBody` (`app/api_request.go:15-33`):

- `http.MaxBytesReader` limit: **1 MiB** default (`apiJSONBodyMaxBytes`),
  **4 MiB** for `/api/rules/validate` and `/api/rules/batch`
  (`apiJSONBatchBodyMaxBytes`) (`app/api_request.go:10-13`); login 16 KiB
  (`app/web_auth_api.go:18`); package stage raw body 32 MiB+16 KiB+4 KiB.
- `DisallowUnknownFields`; exactly one JSON value (trailing data → error).
- Over-limit, unknown field, trailing data, type mismatch → handler answers
  **400** `{"error":"invalid request body"}` (not 413).
- Go-specific semantics to reproduce: object keys match struct tags
  **case-insensitively** (`"IN_PORT"` fills `in_port`); duplicate keys: last
  wins; `null` for a non-pointer field leaves the zero value; numbers into
  `int` fields must be integral; no Content-Type check (except login).
- Content-Type is not checked for API writes (only `/api/auth/login`).

### 2.6 Error body shapes

| Kind | Status | Content-Type | Body | Source |
| --- | --- | --- | --- | --- |
| Generic business error | 4xx/5xx | `application/json` | `{"error":"<text>"}` | everywhere via `writeJSON` |
| Validation | 400/404 | `application/json` | `{"error":"<summary>","issues":[{scope,index?,id?,field?,message}]}` | `app/api.go:65-86,1924-1929` |
| Rule write validation | 400/404 | `application/json` | `ruleValidateResponse` = `{"valid":false,"error":..., "create"?/"update"?/"delete_ids"?/"set_enabled"?, "issues":[...]}` | `app/api.go:73-81` |
| Web-auth error | 400/401/403/415/503 | `application/json` | `{"error":"<text>","code":"<code>"}` | `app/web_auth.go:680-683` |
| Unauthorized | 401 | `text/plain; charset=utf-8` | `unauthorized\n` (+ `X-Veer-Auth-Reason` when a session cookie was refused) | `app/api.go:782-788` |
| Rate limited | 429 | `application/json` | `{"error":"too many authentication attempts"}` + `Retry-After: <ceil seconds, ≥1>` | `app/api.go:772-780` |
| Method not allowed | 405 | `text/plain; charset=utf-8` | `method not allowed\n` (no `Allow` header) | `http.Error` throughout |
| Not found (mux / FileServer / `http.NotFound`) | 404 | `text/plain; charset=utf-8` | `404 page not found\n` | `app/api.go:226-232` |

`ruleValidationIssue` (`app/api.go:65-71`): `scope` (always), `index` (omit
0, 1-based), `id` (omit 0), `field` (omit ""), `message` (always). Summary
`error` = first issue formatted `scope[index] field: message`, or
`scope#id field: message` when index is 0 and id > 0, or `scope field: ...`
(`app/api.go:1907-1922`). Scopes: `create`, `update`, `delete`, `toggle`,
`set_enabled`, `delete_ids`, `persist`, `request` (batch empty).

**UI contract on messages**: the WebUI maps raw English `message` strings to
translations by exact text (after stripping a known field-name prefix such as
`out_source_ip `) and by prefixes `listener conflicts with `,
`HTTP route conflicts with `, `HTTPS route conflicts with `,
`overlaps with ipv6 assignment #`, `child_interface conflicts with egress nat #`,
`egress nat scope conflicts with egress nat #`,
`mac_address conflicts with reservation #`, `ipv4_address conflicts with reservation #`
(`app/web/js/rules.js:329-470`). Validation message texts are therefore a
compatibility contract, not free text. Handlers also decide 404 vs 400 by
exact message (`rule not found`, `site not found`, `range not found`,
`egress nat not found`, `managed network not found`,
`managed network reservation not found`, `ipv6 assignment not found`;
`app/api.go:1940-1947`, `app/api_validation.go:887`).

### 2.7 ServeMux behaviours inherited from Go

- Exact patterns (`/api/rules`) do not match `/api/rules/`; such paths fall
  to `/` which returns **404** for anything under `/api/` (`app/api.go:225-229`).
  That 404 is returned **without an auth check** (unknown `/api/x` → 404
  even unauthenticated; a wrong Bearer still counts as a failure).
- Unclean paths (`//`, `/./`, `/../`) → `307` to the cleaned path (Go 1.22+
  ServeMux; FileServer's own redirects below are `301`).
- `/debug/pprof` (no slash) → `307` to `/debug/pprof/`.
- `HEAD` is not mapped to `GET` by handlers that check `r.Method == GET` → 405.

---

## 3. Authentication and authorization

### 3.1 Modes

| Mode | Carrier | Where accepted | Source |
| --- | --- | --- | --- |
| Unauthenticated | — | `/healthz`, `/readyz`, `/api/auth/session`, `/api/auth/login`, `/api/auth/logout` (no-op without session), static UI, unknown `/api/*` (404) | `app/api.go:180-238`, `app/web_auth_api.go:76-80` |
| Bearer | `Authorization: Bearer <web_token>` | all `/api/*`, `/metrics`, `/debug/pprof/*` | `app/web_auth.go:597-637` |
| Session cookie | `veer_session` (+ `X-Veer-CSRF` on unsafe methods) | same set | `app/web_auth.go:638-676` |
| Plugin admin | `X-Veer-Plugin-Admin: <plugin_admin_token>` **in addition** to Bearer/session | admin routes (§3.9) | `app/api.go:802-832` |
| Login realms | `token` (web_token typed in) / `system` (host account) | `POST /api/auth/login` only | `app/web_auth_api.go:143-237` |

Paths the web-auth middleware inspects: `apiCredentialProtectedPath` =
`/metrics`, `/api`, `/api/*`; plus `/debug/pprof`, `/debug/pprof/*`
(`app/api.go:748-750`, `app/web_auth.go:585-587`). Other paths skip it.

### 3.2 Request identification (`webAuth.middleware`, `app/web_auth.go:614-678`)

1. If an `Authorization` header is present (non-blank) the cookie is **never
   consulted**:
   - exactly two whitespace-separated fields, first `Bearer`
     (case-insensitive), second constant-time-equal to trimmed `web_token`
     → identity `{realm:"token", via:"bearer"}`; the client's failure count
     is reset;
   - otherwise (wrong token, `Basic ...`, malformed) → one failure is
     counted; if the client is over the limit → **429** immediately; else
     log `auth: bearer token rejected client=<ip>` and continue
     unauthenticated (route then gives 401).
   A correct token is accepted even while the client is locked out.
2. Else, cookie `veer_session` (non-empty): decode + check (§3.4). Refused →
   remember the reason, emit a clearing `Set-Cookie`, continue
   unauthenticated (no failure counted).
3. Valid session and method not GET/HEAD/OPTIONS and path ≠ `/api/auth/login`:
   origin check (§3.5) → `403 {"code":"cross_origin"}`; then
   `X-Veer-CSRF` must be HMAC-equal to the session CSRF token → else
   `403 {"error":"missing or invalid X-Veer-CSRF header","code":"csrf"}`.
4. Sliding refresh: unless `X-Veer-Background` is present (any non-empty
   value), if `now - seen >= 60 s` re-issue the cookie with `seen=now`.

Route gate `authorizedAPIRequest` (`app/api.go:847-861`): authorized iff the
middleware attached an identity (fallback Bearer compare only when the
handler is used without the middleware, i.e. tests).

### 3.3 Session cookie and ticket format

Constants `app/web_auth.go:42-57`.

- Cookie: `veer_session=<ticket>; Path=/; HttpOnly; [Secure;] SameSite=Strict`
  — no Expires/Max-Age (browser-session cookie). `Secure` iff the client's
  connection is HTTPS (`r.TLS != nil`, or trusted proxy says https).
  Clearing cookie: same attributes plus `Max-Age=0` (Go writes `Max-Age=0`
  for `MaxAge:-1`) (`:329-350`).
- Ticket = `base64url_nopad(JSON) + "." + base64url_nopad(HMAC-SHA256(key, "veer-session\0" + body + "\0"))`
  where `body` is the first base64 segment (`:242-255`). Max cookie value
  4096 bytes (`:258`).
- JSON (`:72-80`, field order as emitted by Go):
  `{"v":1,"sid":"<22-char base64url of 16 random bytes>","realm":"token|system","user":"<omitted for token>","iat":<unix s>,"seen":<unix s>,"fp":"<fingerprint>"}`.
  Decode requires `v == 1` and non-empty `sid` (`:275`).
- HMAC helper `mac(parts...)` = HMAC-SHA256 over each part followed by a
  NUL byte (`:242-249`).
- CSRF token = `base64url_nopad(mac("csrf", sid)[:18])` (24 chars), stable
  for the session's lifetime (`:281-283`).
- Fingerprints: token realm `base64url(mac("token", trimmed web_token)[:16])`;
  system realm `base64url(mac("system", user, shadowHash)[:16])` (`:285-295`).
- Key: `auth/session.key` under the working dir, exactly **32 raw bytes**,
  mode 0600 (permissions tightened if group/other bits set), dir 0700;
  created via temp file + `link()` so concurrent creators converge; a
  regular file of wrong size is a **startup error**
  (`panel session key: ...`) (`:167-240`, `app/api.go:140-143`). Rust must
  read the Go-created key and Go-created tickets (and vice versa for
  rollback).

### 3.4 Session validity checks (every request, `checkSession`, `app/web_auth.go:358-393`)

In order, first failure wins (value goes to `X-Veer-Auth-Reason` on the 401
and to `refused` in `/api/auth/session`):

| Reason | Condition |
| --- | --- |
| `session_invalid` | bad signature/format, `iat` > now+5 min, unknown realm |
| `session_expired` | now ≥ `iat` + `web_session_max_hours` (default 12, 1..720) |
| `session_idle` | now ≥ `seen` + `web_session_idle_minutes` (default 30, 1..1440) |
| `session_realm_disabled` | realm no longer in `web_auth_realms` |
| `session_revoked` | sid in revocation set |
| `session_credentials_changed` | token realm: fingerprint ≠ current web_token fp; system realm: fp ≠ fp(user, current shadow hash) |
| `session_insecure_channel` | system realm and current connection not allowed for system login (§3.8) |
| `session_account_refused` | system account now locked/expired/not admin/unreadable files |

Defaults/limits: `app/config_web_auth.go:17-21,45-49,88-102`.

Revocations: table `web_session_revocations(session_id, expires_unix)`;
`INSERT OR REPLACE` on logout/re-login; in-memory cache reloaded from DB at
most every 15 s (expired rows deleted on reload), so a logout handled by
the other process of a hot restart is honoured within 15 s
(`app/web_auth.go:685-752`).

### 3.5 Origin / Sec-Fetch-Site check (`sameOriginRequest`, `app/web_auth.go:496-528`)

- `Sec-Fetch-Site` present and not `same-origin`/`none` → reject.
- No `Origin` → accept. `Origin` must parse with scheme http/https and a
  host. Compare `normalizeOriginHost(origin.host, origin.scheme)` with
  `normalizeOriginHost(Host, origin.scheme)`; when the TCP peer is a trusted
  proxy and `X-Forwarded-Host` is present, its last header's last
  comma-element replaces `Host`. Normalisation: lower-case; default port
  (443 for https, 80 for http) dropped; IPv6 brackets handled via
  SplitHostPort/JoinHostPort.
- Applied to: unsafe methods with a valid session cookie (not to Bearer),
  and always to `POST /api/auth/login`.

### 3.6 Rate limiting and lockout (`app/api.go:30-32,644-746`)

- One in-memory limiter per process, shared by wrong Bearer tokens and web
  logins; not persisted.
- Key: IPv4 address; IPv6 → `<prefix>/64`; non-IP strings as-is
  (`apiAuthLimiterKey`). Client = trusted-proxy-reported client (§3.7),
  else TCP peer IP.
- Window 60 s from the first failure; **10** failures allowed; the 11th
  attempt within the window → 429 with `Retry-After` = remaining seconds
  (ceil, min 1).
- Table bounded at 4096 keys: on overflow prune expired, then evict the
  oldest window; never refuse a new key because the table is full.
- Success resets the key.
- Login reserves an attempt **before** verifying (so N concurrent requests
  can verify at most 10 passwords); success resets; a request that could
  not be decided (503 system accounts unavailable / busy) gives its attempt
  back (`release`). Refusals before verification (bad body 400/415, unknown
  realm, realm disabled 403, insecure channel 403, cross-origin 403) don't
  count. A correct password from a locked-out client still gets 429.
- Missing credentials and refused cookies never count.
- Plugin-admin token failures (403) are not rate limited.

### 3.7 Trusted proxies and `X-Forwarded-*` (`webAuth.transport`, `app/web_auth.go:395-464`)

- `web_trusted_proxies`: list of IPs or CIDRs (`app/config_web_auth.go:119-139`).
- Peer not trusted → client = peer; `relayed = true` if any of
  `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Forwarded-Host`,
  `X-Real-Ip` is present (`apiPlainRequestRelayed`); `https = r.TLS != nil`.
- Peer trusted:
  - all `X-Forwarded-For` values concatenated, walked **right to left**;
    the first parsable IP that is not a trusted proxy is the client
    (stop at an unparsable entry); `viaProxy=true` if XFF present;
  - `X-Forwarded-Proto`: last header, last comma-element, `https`
    case-insensitive → `https=true` (otherwise false, even on a TLS
    connection); `viaProxy=true`.
  - `Forwarded` (RFC 7239) is **not** used for trusted proxies (only by the
    plain-HTTP guard, which uses first elements). Asymmetry is intentional
    in code; reproduce as-is.
- `client=` in logs and the limiter key use the resolved client.

### 3.8 System accounts (`app/system_accounts.go`, `internal/unixcrypt`)

Transport rule `systemTransportAllowed` (`app/web_auth.go:466-492`), first
match:
1. via trusted proxy (`viaProxy`): allowed iff proxy says https;
2. `r.TLS != nil` → allowed;
3. `relayed` (forward headers from an untrusted peer) → refused;
4. peer not loopback → refused (`plain HTTP from a remote client`);
5. a forward relays to the panel port (`panelRelayForward`) → refused;
6. else allowed (loopback plain HTTP).

Account decision (`account`, `app/system_accounts.go:274-315`):
- Name valid: 1..256 bytes, no `:` `,` `/` whitespace/control, not
  starting with `+`/`-` (`:262-272`).
- Files `/etc/passwd`, `/etc/shadow`, `/etc/group` (max 16 MiB each;
  `#`, `+`, `-` lines skipped; first entry wins); cache invalidated when any
  file's size/mtime changes or after 30 s (`:122-144,159-246`). Any read
  error → `503 unavailable` at login, `accounts_unreadable` in session view.
- Missing passwd or shadow entry → `unknown_user`.
- Admin = member (supplementary list or primary gid) of a group in
  `web_admin_groups` (default `["sudo","wheel"]`; explicit `[]` = uid 0 only)
  (`app/config_web_auth.go:104-112`).
- uid 0: allowed unless `web_root_login: false` (`root_disabled`);
  non-root: must be admin (`not_admin`).
- Shadow refusals mirror pam_unix (`:317-342`): empty hash `no_password`;
  `!`/`*` prefix `locked`; unknown scheme `unsupported_hash`; expire day
  reached `account_expired`; `lastChange == 0` `password_expired`;
  past max days → `password_expired`, past max+inactive →
  `account_inactive`.
- Hash schemes (`internal/unixcrypt/crypt.go:41-100`): `$y$` yescrypt,
  `$6$` sha512crypt, `$5$` sha256crypt, `$1$` md5crypt, `$2a$/$2b$/$2y$`
  bcrypt; DES and others unsupported. Limits: sha rounds ≤ 10,000,000,
  yescrypt V ≤ 1 GiB and t ≤ 16, password ≤ 4096 bytes (longer → mismatch).
  Constant-time compare.
- Empty password → `empty_password`. Refused accounts still burn a decoy
  yescrypt (`$y$j9T$...`) so timing matches (`:359-365`).
- At most **2** concurrent system verifications; waiting > 10 s or client
  gone → `503 unavailable` (`app/web_auth.go:54-55`, `app/web_auth_api.go:241-266`).
- All refusal reasons are logged only; the client always gets
  `401 invalid_credentials`.

### 3.9 Plugin admin token (`app/api.go:802-832`)

- Header `X-Veer-Plugin-Admin`, trimmed, constant-time compared with trimmed
  `plugin_admin_token`; empty config disables the admin API entirely.
- Failure order: config empty → `403 {"error":"plugin administration API is disabled; configure plugin_admin_token"}`;
  header wrong/missing → `403 {"error":"plugin administrator authorization is required"}`.
- Checked **before** the method check on `pluginAdminMiddleware` routes
  (wrong method without admin → 403, with admin → 405).
- Routes wrapped entirely: `/api/plugins/reload`,
  `/api/plugin-packages/{stage,apply,apply-batch,rollback,uninstall}`,
  `/api/plugin-repositories/{refresh,stage,plan}`,
  `/api/plugin-event-dead-letters/{retry,discard}` (`app/api.go:339-433`).
- Per-method (non-GET needs admin): `/api/plugin-trust`,
  `/api/plugin-repositories`, `/api/plugin-repository-policies`,
  `/api/plugin-secrets`, `PUT|POST /api/plugins/{id}/state`.

### 3.10 Remote-install policy gate (`app/api_plugin_install_policy.go:8-35`)

When `plugins_remote_install_enabled` is false (default), requests matching
`/api/plugins/reload`, `/api/plugin-trust[/...]`,
`/api/plugin-repositories[/...]`, `/api/plugin-repository-policies[/...]`
(**all methods, including GET**), or any non-GET under `/api/plugin-packages/`
get: 401 if unauthenticated, else
`403 {"error":"remote plugin installation is disabled; configure plugins_remote_install_enabled locally and restart Veer"}`
— before any admin-token or method check.

### 3.11 Auth endpoints

#### `GET /api/auth/session` (`app/web_auth_api.go:106-141`)
No credentials needed; always 200 (non-GET → 405). Body `webSessionView`
(`:35-74`):

```json
{
  "authenticated": true,
  "identity": {"realm":"system","user":"root","name":"root@system","via":"session"},
  "csrf_token": "...",
  "session": {"issued_at":"...Z","expires_at":"...Z","idle_timeout_seconds":1800},
  "refused": "session_idle",
  "methods": {
    "realms": ["token"],
    "system": {"enabled":false,"available":false,"reason":"disabled","default_user":"root"},
    "token":  {"enabled":true,"available":true}
  },
  "transport": {"secure":false,"loopback":true}
}
```
- `identity`, `csrf_token`, `session` omitted when unauthenticated;
  since v0.8.0 `csrf_token` only for a request whose `X-Veer-CSRF` header
  already has it (the login answer hands it out);
  `refused` only when unauthenticated with a refused cookie (cleared when
  authenticated). Bearer callers: `identity.via="bearer"`, `realm="token"`,
  `name="token"`, no `user`/`csrf_token`/`session`.
- `identity.name`: `<user>@system` or `token`.
- `methods.realms`: configured order, deduped; default `["token"]` when
  `web_auth_realms` unset.
- `token.available == token.enabled`. `system.default_user` = `"root"`
  whenever root login is allowed (even if the realm is disabled).
  `system.reason` precedence: `disabled` → `insecure_channel` →
  `accounts_unreadable`; `available` only if none.
- `transport.secure` = client https; `loopback` = peer loopback and not
  via proxy and not relayed.
- A wrong Bearer on this path still counts as a failure (can yield 429).

#### `POST /api/auth/login` (`app/web_auth_api.go:143-237`)
Order of checks → response:
1. method ≠ POST → 405 text.
2. `Content-Type` media type ≠ `application/json` → `415 {"code":"bad_request","error":"login requires a JSON body"}`.
3. origin check fails → `403 cross_origin` (`request origin does not match this panel`).
4. Body (≤16 KiB, strict, single value) `{"realm":"system|token","username":"","password":"","token":""}` → bad → `400 bad_request` (`invalid login request`).
5. realm (trimmed, lower-cased) not system/token → `400 bad_request` (`realm must be system or token`).
6. realm not enabled → `403 realm_disabled` (`this login method is not enabled (web_auth_realms)`).
7. token realm: reserve attempt (429 possible); `trim(token)` ≠ web_token → `401 invalid_credentials` (`invalid credentials`). Plain-HTTP success logs a warning.
8. system realm: transport not allowed → `403 insecure_channel` (`system account login needs HTTPS (web_tls) or a connection from this host`); reserve attempt; undecidable → `503 unavailable` (`system account login is unavailable; see the Veer log`); refused/bad password → `401 invalid_credentials`.
9. Success: reset limiter; if the request already had a valid **session**,
   revoke that session id; issue a new ticket + cookie; 200 with the same
   body as `GET /api/auth/session` for the new identity.
CSRF is not required on login (exempt path), but the origin check is.

#### `POST /api/auth/logout` (`app/web_auth_api.go:277-292`)
With a valid session: CSRF + origin enforced by the middleware; revokes the
sid until its absolute expiry; always clears the cookie; 200 `{"ok":true}`.
Without a session: no CSRF needed, same 200 response.

### 3.12 Auth log lines (fail2ban contract; `client=` precedes `user=`)

```
auth: login accepted client=<ip> realm=<realm> user=<u> session=<first 8 of sid>
auth: login failed client=<ip> realm=<realm> user=<u> reason=<reason>
auth: login refused client=<ip> realm=<realm> user=<u> reason=realm_disabled
auth: login refused client=<ip> realm=system user=<u> reason=insecure_channel (<why>)
auth: bearer token rejected client=<ip>
auth: token login over plain HTTP client=<ip>; enable web_tls so the token is not sent in clear text
auth: system login busy client=<ip>
auth: system accounts unreadable: <err>
auth: logout client=<ip> realm=<realm> user=<u> session=<8>
auth: record logout: <err>
web login: realms <a, b>; sessions end after <Go duration e.g. 30m0s> idle or <12h0m0s>
web login: system accounts are unavailable: <err>
web login: web_tls is off, so system accounts can log in only from this host (or through web_trusted_proxies over HTTPS)
web login: system accounts allowed: uid 0 yes|no, groups <g1, g2>|(none)
```
`user` sanitised: keep `[A-Za-z0-9._\-@$]`, others → `?`, max 64 runes then
`...`, empty → `-` (`app/web_auth.go:530-552`). Durations use Go
`time.Duration.String()` format. Sources: `app/web_auth.go:634,754-773`,
`app/web_auth_api.go:178-288`.

---

## 4. Route inventory

71 `ServeMux` patterns (`app/api.go:176-601`, `app/api_pprof.go:15-21`,
`app/web_auth_api.go:76-80`) plus 6 hand-parsed sub-routes under
`/api/plugins/` and the pprof named profiles.

Auth column: `none`, `A` = Bearer or session (+CSRF on unsafe methods),
`A+P` = A plus plugin admin token, `A/P` = A for GET, A+P otherwise,
`G` = blocked by remote-install gate when disabled (§3.10).

| # | Path | Methods | Auth | Handler |
| --- | --- | --- | --- | --- |
| 1 | `/healthz` | GET | none | `app/api.go:180` |
| 2 | `/readyz` | GET | none | `app/api.go:188` |
| 3 | `/metrics` | GET | A | `app/api_plugin_metrics.go:14` |
| 4-8 | `/debug/pprof/` (+named profiles), `/cmdline`, `/profile`, `/symbol`, `/trace` | GET (Go pprof; symbol also POST) | A | `app/api_pprof.go:15-21` |
| 9 | `/api/auth/session` | GET | none | `app/web_auth_api.go:134` |
| 10 | `/api/auth/login` | POST | none | `app/web_auth_api.go:143` |
| 11 | `/api/auth/logout` | POST | session+CSRF (or none) | `app/web_auth_api.go:277` |
| 12 | `/` (static UI) | any (FileServer) | none | `app/api.go:225` |
| 13 | `/api/host-network` | GET | A | `app/api_ipv6.go:11` |
| 14 | `/api/interfaces` | GET | A | `app/api.go:863` |
| 15 | `/api/tags` | GET | A | `app/api.go:310` |
| 16 | `/api/rules` | GET POST PUT DELETE | A | `app/api.go:470` |
| 17 | `/api/rules/validate` | POST | A | `app/api.go:1256` |
| 18 | `/api/rules/batch` | POST | A | `app/api.go:1281` |
| 19 | `/api/rules/toggle` | POST | A | `app/api.go:2044` |
| 20 | `/api/rules/enabled` | POST | A | `app/api.go:2044` |
| 21 | `/api/rules/stats` | GET | A | `app/api.go:3881` |
| 22 | `/api/sites` | GET POST PUT DELETE | A | `app/api.go:484` |
| 23 | `/api/sites/toggle` | POST | A | `app/api.go:2280` |
| 24 | `/api/sites/enabled` | POST | A | `app/api.go:2280` |
| 25 | `/api/sites/stats` | GET | A | `app/api.go:4097` |
| 26 | `/api/ranges` | GET POST PUT DELETE | A | `app/api.go:498` |
| 27 | `/api/ranges/toggle` | POST | A | `app/api.go:3288` |
| 28 | `/api/ranges/stats` | GET | A | `app/api.go:3954` |
| 29 | `/api/egress-nats` | GET POST PUT DELETE | A | `app/api.go:512` |
| 30 | `/api/egress-nats/toggle` | POST | A | `app/api.go:3448` |
| 31 | `/api/egress-nats/stats` | GET | A | `app/api.go:4027` |
| 32 | `/api/stats/current-conns` | GET | A | `app/api.go:4106` |
| 33 | `/api/managed-networks` | GET POST PUT DELETE | A | `app/api.go:246` |
| 34 | `/api/managed-networks/toggle` | POST | A | `app/api_managed_networks.go:552` |
| 35 | `/api/managed-networks/persist-bridge` | POST | A | `app/api_managed_networks.go:595` |
| 36 | `/api/managed-networks/reload-runtime` | POST | A | `app/api_managed_networks.go:657` |
| 37 | `/api/managed-networks/repair` | POST | A | `app/api_managed_networks.go:665` |
| 38 | `/api/managed-networks/runtime-status` | GET | A | `app/api_managed_networks.go:694` |
| 39 | `/api/managed-network-reservations` | GET POST PUT DELETE | A | `app/api.go:275` |
| 40 | `/api/managed-network-reservation-candidates` | GET | A | `app/api.go:289` |
| 41 | `/api/ipv6-assignments` | GET POST PUT DELETE | A | `app/api.go:296` |
| 42 | `/api/workers` | GET | A | `app/api.go:2633` |
| 43 | `/api/kernel/runtime` | GET | A | `app/api.go:3179` |
| 44 | `/api/kernel/runtime/dismiss-note` | POST | A | `app/api.go:3188` |
| 45 | `/api/plugins` | GET | A | `app/api.go:321` |
| 46 | `/api/plugin-sdk-contract` | GET | A | `app/api.go:332` |
| 47 | `/api/plugins/reload` | POST | A+P, G | `app/api.go:339` |
| 48 | `/api/plugin-admin/status` | GET | A | `app/api.go:438` |
| 49 | `/api/plugins/{id}/state` | GET; PUT/POST | A; A+P | `app/api_plugin_data.go:113` |
| 50 | `/api/plugins/{id}/resources/{res}` | GET POST | A | `app/api_plugin_data.go:216` |
| 51 | `/api/plugins/{id}/resources/{res}/{key}` | GET PUT DELETE | A | `app/api_plugin_data.go:216` |
| 52 | `/api/plugins/{id}/actions/{action}` | POST | A | `app/api_plugin_data.go:293` |
| 53 | `/api/plugins/{id}/logs` | GET | A | `app/plugin_control_logs.go:290` |
| 54 | `/api/plugins/{id}/assets/{path...}` | GET HEAD | A | `app/plugin_assets.go:90` |
| 55 | `/api/plugin-packages/stage` | POST (raw body) | A+P, G | `app/api_plugin_packages.go:13` |
| 56 | `/api/plugin-packages/apply` | POST | A+P, G | `app/api_plugin_packages.go:53` |
| 57 | `/api/plugin-packages/apply-batch` | POST | A+P, G | `app/api_plugin_packages.go:79` |
| 58 | `/api/plugin-packages/rollback` | POST | A+P, G | `app/api_plugin_packages.go:249` |
| 59 | `/api/plugin-packages/uninstall` | POST | A+P, G | `app/api_plugin_packages.go:275` |
| 60 | `/api/plugin-packages/history` | GET | A | `app/api_plugin_packages.go:109` |
| 61 | `/api/plugin-packages/provenance` | GET | A | `app/api_plugin_packages.go:130` |
| 62 | `/api/plugin-packages/probations` | GET | A | `app/api_plugin_packages.go:165` |
| 63 | `/api/plugin-packages/probation-groups` | GET | A | `app/api_plugin_packages.go:200` |
| 64 | `/api/plugin-trust` | GET POST DELETE | A/P, G | `app/api_plugin_packages.go:301` |
| 65 | `/api/plugin-repositories` | GET POST DELETE | A/P, G | `app/api_plugin_repositories.go:9` |
| 66 | `/api/plugin-repositories/catalog` | GET | A, G | `app/api_plugin_repositories.go:60` |
| 67 | `/api/plugin-repositories/refresh` | POST | A+P, G | `app/api_plugin_repositories.go:81` |
| 68 | `/api/plugin-repositories/stage` | POST | A+P, G | `app/api_plugin_repositories.go:109` |
| 69 | `/api/plugin-repositories/plan` | POST | A+P, G | `app/api_plugin_repositories.go:137` |
| 70 | `/api/plugin-repositories/updates` | GET | A, G | `app/api_plugin_repositories.go:219` |
| 71 | `/api/plugin-repository-policies` | GET PUT DELETE | A/P, G | `app/api_plugin_repositories.go:168` |
| 72 | `/api/plugin-audit` | GET | A | `app/api_plugin_audit.go:53` |
| 73 | `/api/plugin-event-dead-letters` | GET | A | `app/api_plugin_events.go:21` |
| 74 | `/api/plugin-event-dead-letters/retry` | POST | A+P | `app/api_plugin_events.go:63` |
| 75 | `/api/plugin-event-dead-letters/discard` | POST | A+P | `app/api_plugin_events.go:85` |
| 76 | `/api/plugin-secrets` | GET; POST | A; A+P | `app/api_plugin_secrets.go:8` |

Every unlisted method on a listed path → 405 text (after auth; after admin
check on A+P routes).

---

## 5. Route details

### 5.1 Probes, metrics, profiling

**`GET /healthz`** → 200 `{"status":"ok"}` (`app/api.go:180-187`).

**`GET /readyz`** (`app/api.go:188-216`): 200 when ready, else 503.
```json
{"dataplane":{"applied_generation":12,"desired_generation":12,"pending_generations":0,"status":"applied"},
 "plugins":{"status":"applied"},"ready":true,"status":"ready"}
```
(map-encoded → keys alphabetical, as shown). `status`: `ready`; else
`error` if dataplane or plugin status is `error`; else `reconciling` if
dataplane `pending`; else `starting`. `dataplane.status` ∈
`applied|pending|error` (`unavailable` with no process manager); only the
four listed dataplane keys and `plugins.status` are exposed — no error text
(`app/controlplane_reconcile.go:179-238`). Readiness logic:
`app/procmgr.go:500-` (`isReadyLocked`: not ready before first apply;
pending > settling window, reconcile/worker/plugin errors, recent worker
registration failure, workers not at desired generation, egress NAT plans
unavailable → 503).

**`GET /metrics`** (`app/api_plugin_metrics.go:14-226`): Prometheus text
0.0.4. `# HELP`/`# TYPE` headers for all `veer_plugin_*` families emitted
first in fixed order (`:34-67`), then samples per plugin sorted by
`plugin_id`; label keys sorted; values `strconv.FormatFloat(v,'g',-1,64)`;
label escaping `\` `\n` `"`. Plugin-provided names sanitised to
`[A-Za-z_][A-Za-z0-9_]*`.

**`/debug/pprof/*`**: Go `net/http/pprof` (Index, Cmdline, Profile, Symbol,
Trace; Index also serves `goroutine`, `heap`, `allocs`, `block`, `mutex`,
`threadcreate`). `seconds` ≥ WriteTimeout (30 s) → 400. A Rust daemon cannot
produce Go profiles — **decision needed** (keep path + auth and return 404,
or serve a Rust profiler). Tests: `app/api_pprof_test.go`.

### 5.2 Discovery

**`GET /api/interfaces`** (`app/api.go:863-878`): array of
`{"name","addrs":[...],"parent"?,"kind"?}` (`internal/netinfo/types.go:3-11`).
`?include_internal=true` (exact string) keeps plugin-internal links;
otherwise links that plugins mark internal are hidden
(`app/interface_visibility.go:57-66`). Quirk: an interface without
addresses has `"addrs": null` (copy via `append([]string(nil), ...)`,
`app/host_network.go:45-48`) — docs/API.md shows `[]`.

**`GET /api/host-network`** (`app/api_ipv6.go:11-29`):
`{"interfaces":[HostNetworkInterface...],"host":{...}}`;
`interfaces` never null. `HostNetworkInterface`
(`internal/netinfo/types.go:20-27`): `name`, `kind`?, `parent`?,
`default_ipv4_route`? (omit false), `default_ipv6_route`?, `addresses`?
(`{family:"ipv4|ipv6",ip,cidr,prefix_len}`). `host`
(`app/model.go:101-107`): `name`?, `os`, `arch`, `kernel_release`?,
`uptime_seconds`? (float). Same `include_internal` rule.

**`GET /api/tags`** → `cfg.tags` array (`[]` if unset) (`app/api.go:310-320`).

### 5.3 Rules

Model `Rule` (`app/model.go:10-25`), all keys always present:
`id, in_interface, in_ip, in_port, out_interface, out_ip, out_source_ip,
out_port, protocol, remark, tag, enabled, transparent, engine_preference`.

**GET `/api/rules`** (`app/api.go:880-910`): `[]RuleStatus`
(`app/model.go:262-271`) = Rule + `status` (`running|stopped|error`),
`effective_engine`, `effective_kernel_engine`?, `kernel_eligible`,
`kernel_reason`?, `fallback_reason`?, `runtime_error`?. Includes plugin
synthetic forward rules (`loadEffectiveForwardRules`, `:912-934`). Empty →
`[]`. Filters (`parseRuleFilter`, `:1043-1089`; bad value → 400
`{"error":"invalid <x> filter: ..."}`):

| Query | Semantics |
| --- | --- |
| `id`, `ids` | CSV of positive int64 (merged) |
| `tag`, `tags` | CSV, exact (case-sensitive) |
| `protocol`, `protocols` | CSV, lower-cased, ∈ tcp/udp/tcp+udp |
| `status`, `statuses` | CSV ∈ running/stopped/error |
| `enabled`, `transparent` | `1/true/yes/on`, `0/false/no/off` |
| `in_interface`, `out_interface`, `in_ip`, `out_ip`, `out_source_ip` | exact match after trim |
| `in_port`, `out_port` | 1..65535 |
| `q` | lower-cased substring over id, remark, tag, interfaces, IPs, ports, protocol, status, engine_preference, effective_engine, kernel_reason, fallback_reason (`:1229-1254`) |

**POST `/api/rules`** (`app/api.go:1949-1993`): body `Rule` (1 MiB). `id`
must be 0/omitted; `enabled` in body ignored — created enabled. Validation
(`normalizeAndValidateRule`, `:1606-1697`): trims; protocol default `tcp`;
in_ip/out_ip required & normalized; out_source_ip optional specific non-loopback
IP, same family as out_ip, assigned to out_interface (or any local iface);
ports 1..65535; engine_preference auto/userspace/kernel; interfaces must
exist; transparent: IPv4 only, backend not local, no out_source_ip; listener
conflicts vs enabled rules/sites/ranges. Errors → 400 `ruleValidateResponse`
with `create:[normalized]`. Success → 200 the stored Rule (normalized, with
id). Side effect: **synchronous** `pm.redistributeWorkers()`.

**PUT `/api/rules`** (`:1995-2042`): body `Rule` with `id > 0`; `enabled`
kept from DB. 404 if `rule not found` issue, else 400. 200 → Rule. Sync
reconcile.

**DELETE `/api/rules?id=N`** (`:2113-2147`): unparsable id → 400 issue
`delete/id/invalid id`; missing → 404 issue `rule not found`; 200
`{"status":"deleted"}`. Sync reconcile.

**POST `/api/rules/toggle?id=N`** and **`/api/rules/enabled?id=N&enabled=true|false`**
(`:2044-2111`, `app/api_enabled.go:9-19`): method check first (405); for
`/enabled` exactly one `enabled` value `true`/`false` else 400 issue
`toggle/enabled/enabled must be true or false`; id parse → 400
`toggle/id/invalid id`; not found → 404; conflict when enabling → 400
`ruleValidateResponse` with `set_enabled`. 200 `{"enabled":bool,"id":N}`.
Sync reconcile. The WebUI uses only `/toggle` (`app/web/js/init.js:215`).

**POST `/api/rules/validate`** (`:1256-1279`): body `ruleBatchRequest`
`{"create":[Rule],"update":[Rule],"delete_ids":[int],"set_enabled":[{"id","enabled"}]}`
(4 MiB). Always 200 (unless decode 400 / DB 500):
`{"valid":bool,"error"?,"create"?,"update"?,"delete_ids"?,"set_enabled"?,"issues"?}`.
Batch semantics (`prepareRuleBatch`, `:1356-1524`): empty batch →
issue scope `request` `at least one batch operation is required`; deletes
deduped and sorted, unknown ids silently dropped; update duplicates,
updates/toggles of deleted ids, unknown ids → issues; creates forced
`id=0, enabled=true`; conflicts computed over the projected state.

**POST `/api/rules/batch`** (`:1281-1354`): same body; any issue → 400
`ruleValidateResponse`; otherwise one transaction, 200
`{"created"?,"updated"?,"deleted_ids"?,"set_enabled"?}` (all omitempty).
Sync reconcile.

### 5.4 Sites

Model `Site` (`app/model.go:35-48`): `id, domain, listen_ip,
listen_interface, backend_ip, backend_source_ip, backend_http_port,
backend_https_port, quic, tag, enabled, transparent`.

- **GET** (`app/api.go:2149-2191`): `[]SiteStatus` = Site + `status`
  (`running|stopped|error`) + `runtime_error`?; `[]` when empty.
- **POST** (`:2193-2235`): validation messages are single-issue
  `{scope:"create",index:1,field:"site",message}`; listen_ip default
  `0.0.0.0`; created enabled; DB unique-domain constraint → 400 issue
  `field:"domain"` `HTTP|HTTPS route conflicts with site #<id> domain=<d> [HTTP|HTTPS]`
  (`:3118-3177`). 200 → Site. Sync reconcile. An `id` in the body is
  ignored (rule and egress NAT creates reject one).
- **PUT** (`:2237-2278`): `site not found` → 404. Sync reconcile.
- **DELETE `?id=`** (`:2329-2364`): as rules; 200 `{"status":"deleted"}`.
- **POST `/api/sites/toggle?id=`**, **`/api/sites/enabled?id=&enabled=`**
  (`:2280-2327`): 200 `{"enabled","id"}`.
- **GET `/api/sites/stats`** (`:4097-4104`): `[]SiteStatsReport`
  (`app/model.go:418-427`: `site_id, domain, active_conns, total_conns,
  bytes_in, bytes_out, speed_in, speed_out`) sorted by `site_id`; `[]` when empty.

### 5.5 Port ranges

Model `PortRange` (`app/model.go:50-65`): `id, in_interface, in_ip,
start_port, end_port, out_interface, out_ip, out_source_ip, out_start_port,
protocol, remark, tag, enabled, transparent`.

- **GET** (`app/api.go:2372-2430`): `[]PortRangeStatus` (`app/model.go:279-288`)
  with the same runtime fields as RuleStatus.
- **POST/PUT** (`:3206-3286`): issue field `range`; `out_start_port`
  defaults to `start_port`; protocol default `tcp`; created enabled; PUT
  keeps enabled; `range not found` → 404. 200 → PortRange. Sync reconcile.
- **DELETE `?id=`** → `{"status":"deleted"}` (`:3332-3366`).
- **POST `/api/ranges/toggle?id=`** (`:3288-3330`) → `{"enabled","id"}`.
  There is **no** `/api/ranges/enabled`.

### 5.6 Egress NATs

Model `EgressNAT` (`app/model.go:237-247`): `id, parent_interface,
child_interface, out_interface, out_source_ip, protocol, nat_type,
redirect_mode?, enabled`.

- **GET** (`app/api.go:2432-2460`): `[]EgressNATStatus` (`app/model.go:252-260`)
  = EgressNAT + `status`, `effective_engine`, `effective_kernel_engine`?,
  `kernel_eligible`, `kernel_reason`?, `fallback_reason`?. `status` ∈
  `stopped|overridden|idle|error|running` (`app/procmgr.go:3307-3328`); the
  UI maps `overridden`/`idle` specially (`app/web/js/core.js` `statusInfo`).
  Only DB rows (plugin synthetic NATs are not listed here).
- **POST/PUT** (`:3368-3446`, validation `app/api_validation.go:624-703,805-886`):
  `child_interface` `"*"` → `""`; protocol normalized (empty → `tcp+udp`,
  any of tcp/udp/icmp canonical-ordered); nat_type `symmetric` (default) or
  `full_cone`; out_source_ip IPv4 only and local to out_interface. Issue
  field derived from message prefix (`egressNATValidationField`), fallback
  `egress_nat`. Created enabled; `egress nat not found` → 404. Sync
  reconcile. `redirect_mode` is accepted by the decoder, not validated, and
  echoed in the POST/PUT answer, but not stored (no DB column): lists never
  show it (settled by the 3d-2 corpus).
- **DELETE `?id=`** → `{"status":"deleted"}`; **POST `/toggle?id=`** →
  `{"enabled","id"}` (`:3448-3527`).

### 5.7 Managed networks

Model `ManagedNetwork` (`app/model.go:109-131`): `id, name, bridge_mode,
bridge, bridge_mtu, bridge_vlan_aware, uplink_interface, ipv4_enabled,
ipv4_cidr, ipv4_gateway, ipv4_pool_start, ipv4_pool_end, ipv4_dns_servers
(string), ipv6_enabled, ipv6_parent_interface, ipv6_parent_prefix,
ipv6_assignment_mode, auto_egress_nat, remark, enabled`.

- **GET** (`app/api_managed_networks.go:378-395`): `[]ManagedNetworkStatus`
  sorted by id (`app/model.go:133-150`) adding `child_interface_count`,
  `child_interfaces`?, `generated_ipv6_assignment_count`,
  `generated_egress_nat`, `reservation_count`, `preview_warnings`?,
  `repair_recommended`?, `repair_issues`?, `ipv4_runtime_status`?,
  `ipv4_runtime_detail`?, `ipv4_dhcpv4_reply_count`?, `ipv6_runtime_status`?,
  `ipv6_runtime_detail`?, `ipv6_ra_advertisement_count`?,
  `ipv6_dhcpv6_reply_count`?.
- **POST** (`:474-510`): validated before the tx (`prepareManagedNetworkCreate`,
  `:126`), created enabled; 200 → ManagedNetwork.
- **PUT** (`:512-550`): keeps enabled; `managed network not found` → 404.
- **DELETE `?id=`** (`:706-738`) → `{"status":"deleted"}`.
- **POST `/toggle?id=`** (`:552-593`) → `{"enabled","id"}`.
- **POST `/persist-bridge?id=`** (`:595-655`): issue scope `persist`; not
  found 404; non-create mode → 400 `bridge_mode`
  `managed network bridge persistence requires create mode`; persist issue
  → 400 with its field; success flips `bridge_mode` to `existing` and
  returns `PersistBridgeResult` `{"status","bridge","interfaces_path"?,"backup_path"?,"message"?}`
  (`internal/managednet/types.go:105-111`).
- **POST `/reload-runtime`** (`:657-663`): `{"status":"queued"|"success"|<last_result>|"fallback","error"?}`
  (`ManagedNetworkRuntimeReloadResponse`, `app/model.go:172-175`;
  `queueManagedNetworkRuntimeReload`, `:407-457`).
- **POST `/repair`** (`:665-692`): 200 `{"status":"queued","bridges"?,"guest_links"?}`;
  partial failure with changes → 200 `status:"partial"` + `error`; failure
  without changes → 500 `{"error"}`.
- **GET `/runtime-status`** (`:694-704`): `ManagedNetworkRuntimeReloadStatus`
  (`app/model.go:159-170`): `pending` always; `due_at`, `last_requested_at`,
  `last_started_at`, `last_completed_at` (`omitzero` times),
  `last_request_source`?, `last_request_summary`?, `last_result`?,
  `last_applied_summary`?, `last_error`?.
- Side effect for all writes: `maybeRedistributeManagedNetworkWorkers` →
  **queued** runtime reload (asynchronous when the reload loop runs;
  synchronous targeted reload otherwise, falling back to a queued full
  redistribute) (`:397-457`).

### 5.8 Managed-network reservations

Model (`app/model.go:177-189`): `id, managed_network_id, mac_address,
ipv4_address, remark`; status view adds `managed_network_name`,
`managed_network_bridge`.

- **GET** (`app/api_managed_network_reservations.go:167-183`): sorted, `[]`.
- **POST/PUT** (`:194-282`): `managed network not found` → 404 (POST/PUT),
  `managed network reservation not found` → 404 (PUT); DB unique
  constraints → 400 issue on `mac_address` / `ipv4_address`
  (`... conflicts with reservation #<id>`) (`:284-342`). 200 → item.
- **DELETE `?id=`** (`:344-377`): 200 **`{"id":N}`** (differs from other
  deletes).
- **GET `/api/managed-network-reservation-candidates`** (`:185-192`):
  `[]ManagedNetworkReservationCandidate` (`app/model.go:191-208`; always an
  array, `[]` when there are no networks or no candidates:
  `fromManagedNetReservationCandidates` substitutes `[]`). Fields: `managed_network_id`, `managed_network_name`,
  `managed_network_bridge`, `pve_vmid`?, `pve_guest_name`?, `pve_guest_nic`?,
  `child_interface`, `mac_address`, `suggested_ipv4`, `ipv4_candidates`?,
  `suggested_remark`, `status`, `status_message`?, `existing_reservation_id`?,
  `existing_reservation_ipv4`?, `existing_reservation_remark`?.
- Writes queue a managed-network runtime reload.

### 5.9 IPv6 assignments

Model (`app/model.go:212-235`): `id, parent_interface, target_interface,
parent_prefix, assigned_prefix, address, prefix_len, remark, enabled,
ra_advertisement_count?, dhcpv6_reply_count?, runtime_status?,
runtime_detail?`. Only these keys are accepted on input (strict decoder),
so runtime keys may be posted back harmlessly.

- **GET** (`app/api_ipv6.go:31-60`): resolved against current host
  prefixes, sorted by id, runtime stats merged; `[]`.
- **POST/PUT** (`:109-187`): `normalizeAndValidateIPv6Assignment`
  (`app/ipv6_assignment.go:394`); PUT `id` required (`update/id/is required`)
  and `ipv6 assignment not found` → 404. 200 → item. Create stores the
  body's `enabled` as sent (absent means `false`; the UI sends it).
- **DELETE `?id=`** (`:189-222`) → `{"status":"deleted"}`.
- Writes queue a managed-network runtime reload (`:62-67`).

### 5.10 Workers and kernel runtime

**GET `/api/workers`** (`app/api.go:2633-3106`): `WorkerListResponse`
(`app/model.go:305-313`): `page`, `page_size`, `total`, `binary_hash`,
`dataplane` (`DataplaneReconcileStatus`, `app/controlplane_reconcile.go:12-21`:
`status, desired_generation, applied_generation, pending_generations,
retry_count?, last_error?, last_attempt_at?, last_applied_at?`), `plugins`
(`status, retry_count?, last_error?, last_attempt_at?, last_applied_at?`),
`workers` (never null). `WorkerView` (`app/model.go:290-303`): `kind`
(`kernel|rule|range|egress_nat|shared`), `index`, `status`
(`running|stopped|draining|error`), `binary_hash`?, `last_error`?,
`rule_count`?, `range_count`?, `site_count`?, `egress_nat_count`?,
`rules`?, `ranges`?, `egress_nats`?. Item statuses inside rule/range
workers may be `disabled`. Sorted by kind order kernel, rule, range,
egress_nat, shared, then index. Pagination: `page` (invalid/≤0 ignored →
1), `page_size` (absent/≤0 → all, `page=1`, `page_size=total`; >1000 →
1000); page clamped to last. `binary_hash` = master binary hash
(`app/run.go:29`); the UI marks workers whose hash differs as outdated.

**GET `/api/kernel/runtime`** (`app/api.go:3179-3186`):
`KernelRuntimeResponse` (`app/model.go:544-`, engines
`KernelEngineRuntimeView` `app/model.go:441-542`). `?refresh=1` or request
header `Cache-Control` containing `no-cache` forces a fresh snapshot
(otherwise a shared cached snapshot). Many `omitempty`/`omitzero` fields;
always-present keys include `available`, `kernel_capabilities`,
`kernel_xdp_native`, `kernel_helper_module`, `default_engine`,
`configured_order`, `traffic_stats`, `tc_diagnostics`,
`tc_diagnostics_verbose`, `kernel_tc_flow_cache`, the counters without
`omitempty`, and `engines`.

**POST `/api/kernel/runtime/dismiss-note`** (`app/api.go:3188-3204`):
`{"key":"..."}` (strict decode: malformed body or unknown field → 400
`{"error":"invalid request body"}`; trimmed; empty → 400
`{"error":"key is required"}`) →
200 `{"dismissed_note_keys":[sorted keys]}`; in-memory only, invalidates
the cached snapshot (`app/kernel_runtime_log.go:253-295`).

### 5.11 Statistics

**GET `/api/rules/stats`, `/api/ranges/stats`, `/api/egress-nats/stats`**
(`app/api.go:3529-4095`). Query (`parseStatsListQuery`, `:3529-3570`):

| Param | Rule |
| --- | --- |
| `page` | default 1; non-int or ≤0 → 400 `{"error":"invalid page"}`; clamped to last page |
| `page_size` | default 20; non-int/≤0 → 400 `invalid page_size`; >500 → 500 |
| `sort_key` | must be in the allowed set else 400 `invalid sort_key`; default sort by id |
| `sort_asc` | bool forms as above, default true; bad → 400 `invalid sort_asc` |

Allowed sort keys — rules: `rule_id, remark, current_conns, total_conns,
rejected_conns, speed_in, speed_out, bytes_in, bytes_out`; ranges: same with
`range_id`; egress NATs: `egress_nat_id, parent_interface, child_interface,
out_interface, out_source_ip, protocol, nat_type, current_conns,
total_conns, speed_in, speed_out, bytes_in, bytes_out`. String sorts are
case-insensitive; ties broken by id.

Response `{"page","page_size","total","sort_key"?,"sort_asc","items":[...]}`
(`items` never null). Items: `RuleStatsReport` + `remark`
(`rule_id, active_conns, total_conns, rejected_conns, bytes_in, bytes_out,
speed_in, speed_out, nat_table_size, remark`); ranges analogous with
`range_id`; egress NAT items `egress_nat_id, active_conns, total_conns,
bytes_in, bytes_out, speed_in, speed_out, nat_table_size, parent_interface,
child_interface, out_interface, out_source_ip, protocol, nat_type`
(`app/model.go:315-416`). `current_conns` is never serialised here (`json:"-"`).
Side effect: marks kernel stats demand and refreshes the stats cache.

**GET `/api/stats/current-conns`** (`:4106-4167`):
`{"rules":[{"rule_id","current_conns"}],"ranges":[{"range_id",...}],"sites":[{"site_id",...}],"egress_nats":[{"egress_nat_id",...}]}`,
each array non-null and sorted by id.

### 5.12 Plugins (catalog, state, data, assets, logs)

**GET `/api/plugins`** (`app/api.go:321-331`): `PluginCatalog`
(`app/plugin_runtime.go:122-128`): `external_plugins_enabled`, `directory`,
`runtime` (`PluginRuntimeCapabilities`), `hot_reload`? (`:130-148`),
`plugins` ([]LoadedPlugin). Full object model belongs to the plugin
inventory. `plugins` is never `null`: the catalog starts from the builtin
`veer_core` entry (`loadPluginCatalogWithState`).

**GET `/api/plugin-sdk-contract`** → `currentPluginSDKAPIContract()`
(`app/api.go:332-338`).

**POST `/api/plugins/reload`** (`app/api.go:339-371`): optional body (read
only when `Content-Length != 0`) `{"plugin_ids":[...]}`; decode error → 400
`invalid request body`; enters the plugin mutation gate; apply failure →
500 `{"error","catalog"}` + audit `catalog.reload/error`; success →
`pm.redistributeWorkers()` (sync) + audit + 200 catalog.

**GET `/api/plugin-admin/status`** (`app/api.go:438-449`):
`{"authorized":bool,"configured":bool,"exec_enabled":bool,"remote_install_enabled":bool}`
(alphabetical, map). `authorized` reflects the request's
`X-Veer-Plugin-Admin`.

Sub-routes of `/api/plugins/` (`authStaticMiddleware`: 401 text when
unauthenticated). Dispatcher `handlePluginAPIRoute`
(`app/api_plugin_data.go:85-111`): `parts = split(trim(path - "/api/plugins/", "/"), "/")`;
`parts[1]` ∈ `state|resources|actions|logs` → handler; anything else
(including `assets` and fewer than 2 parts) → asset handler (which returns
405 for non-GET/HEAD and 404 for bad shapes). Patterns:
`pluginIDPattern = ^[a-z0-9][a-z0-9_-]{0,63}$`,
`pluginTokenPattern = ^[a-z0-9][a-z0-9_.-]{0,63}$` (`app/plugin_runtime.go:116-117`).
Builtin id `veer_core` (`:81`).

| Route | Behaviour | Source |
| --- | --- | --- |
| `{id}/state` | db nil → 503; extra parts → 404 text; id lower-cased; bad pattern → 404 `plugin not found`; `veer_core` → **403** `built-in plugin cannot be disabled` (also for GET); unknown external → 404. GET → `{"plugin_id","enabled","plugin":LoadedPlugin}`. PUT/POST: admin required, body `{"enabled":bool}` (missing → 400 `enabled is required`), persists, reconciles plugins; reconcile error → **503** `{"error","state","stored":true}`; success → sync `redistributeWorkers` + audit `plugin.state` + 200 state | `app/api_plugin_data.go:113-214` |
| `{id}/resources/{res}[/{key}]` | db nil → 503; 3–4 parts else 404 text; ids lower-cased, pattern miss → 404 `not found`; plugin must be `status:"active"` → else 404 `plugin not found`; unknown resource → 404 `resource not found`; key via `PathUnescape`+lower+token pattern → 400. Method must be in resource `methods` (`list/get/create/update/delete`) else **403** `resource does not allow <m>`. POST with key / PUT,DELETE without key → 404 text. Non-GET enters the plugin mutation gate | `:216-291,725-744` |
| list (GET no key) | `limit` default 1000, 1..5000; `offset` ≥0; empty/non-int → 400 (`limit must be an integer`, `limit must be between 1 and 5000`, `offset must be >= 0`); last value wins. 200 `{"plugin_id","resource_id","records":[...],"total","limit","offset","has_more","runtime_status"?}` | `:398-438,984-1029` |
| get | 404 `record not found`; 200 record | `:440-457` |
| create (POST) | body `{"key"?,"data":<json>,"enabled"?}` (`data` required → 400 `data is required`); key default `rec_<16 hex>`; data canonicalised (`json.Marshal` of `UseNumber` decode → **sorted keys, HTML-escaped**), ≤ `max_record_bytes` (default 64 KiB), schema-validated; migration pending → 409; record limit (default 1000) → 409 `resource record limit reached`; storage quota → **507**; duplicate key → 409 `record key already exists`; success **201** record + `runtime_status`; runtime apply failure → **500** with record + `error` + `runtime_error` + `runtime_status` | `:459-558,790-843` |
| update (PUT key) | as create; secret fields absent or `"__redacted__"` keep old value; identical data+enabled and runtime status not `error` → 200 no-op (no revision bump); 404 `record not found`; success 200 | `:560-668,845-868` |
| delete | 404 `record not found`; 200 `{"status":"deleted","runtime_status":<obj or null>}`; runtime failure → 500 adds `error`,`runtime_error` | `:670-715` |
| `{id}/actions/{action}` | db nil → 503; ≠3 parts → 404; non-POST → 405; ids/pattern → 404 (`not found`/`plugin not found`/`action not found`); body `{"payload":<json>}` (default `{}`) validated against action schema → 400; `runtime_update=="runtime_query"`: 200 `{"plugin_id","action_id","status":"completed","runtime_update","result"}` or 500 with `status:"error"`,`runtime_error`,`error`; otherwise upsert runtime status (`pending`, or `completed` when runtime_update none/empty), apply, 200 `status:"completed"` + `runtime_status`, or 500 `status:"error"` + `runtime_status` + errors | `:293-391` |
| `{id}/logs` | ≠2 parts or bad id → 404 text; unknown external → 404 `plugin not found`; non-GET → 405; `limit` 1..500 (default 100), `level` ∈ debug/info/warn/error, `before_id` > 0; 200 `{"plugin_id","logs":[{sequence,plugin_id,level,message,fields?,event?,worker?,created_at}],"state":{"entries","dropped","persistence_dropped"}}`, newest first | `app/plugin_control_logs.go:22-55,290-366` |
| `{id}/assets/{path}` | GET/HEAD only; `{id}` must match pattern **without** lower-casing; plugin must be active with a static dir and `asset_base_path` (`/api/plugins/<id>/assets/`); served by `http.FileServer` over `os.OpenRoot(staticDir)` (no escapes), directories only if they contain `index.html`, `Cache-Control: no-store`, Content-Type from extension/sniffing, Range/If-Modified-Since per Go FileServer | `app/plugin_assets.go:90-174` |

Record JSON `pluginRecordResponse` (`app/api_plugin_data.go:40-51`):
`id, key, data (raw; null if empty; secret fields "__redacted__"), enabled,
revision, created_at?, updated_at?, runtime_status?, runtime_error?, error?`.
`runtime_status` (`:53-61`): `target_type, target_id, status, revision,
applied_revision, last_error?, updated_at?`. Resource writes publish a
`resource.changed` plugin event (`:549-551`).

The WebUI plugin bridge depends on asset `Content-Type` (`app/web/js/plugins.js:2878-2895`):
text ops accept `text/*` or json/js/css/svg/xml types; `.json` must be
`application/json`/`text/json`/`text/plain`/absent; `.css` `text/css`;
`.js/.mjs` `text/javascript`/`application/javascript`/...; `asset.data_url`
requires `image/*`. It also reads `Content-Length` for size limits. Go's
`mime.TypeByExtension` (built-in table plus `/etc/mime.types` etc. on Linux)
determines these — a Rust table must yield the same types.

### 5.13 Plugin packages (all bodies strict JSON ≤1 MiB unless noted)

| Route | Request | Success | Errors | Source |
| --- | --- | --- | --- | --- |
| POST `/stage` | raw `.veerpkg`/`.tar.gz` body; `?defer_relationships=true|false` | **201** `PluginPackageStage` (`app/plugin_package_types.go:40-82`) | `Content-Length` > 32 MiB+20 KiB → **413**; any of `X-Veer-Plugin-Signer`/`-Public-Key`/`-Signature` → 400; bad flag → 400; stage error → 400 (+audit) | `app/api_plugin_packages.go:13-51`, `app/plugin_package_container.go:22-23` |
| POST `/apply` | `{"stage_id","approved_privilege_digest"?,"approve_unsigned"?,"approve_publisher"?,"remember_publisher"?}` (`app/plugin_package_types.go:83-89`) | 200 result | 409 | `:53-77` |
| POST `/apply-batch` | `{"stages":[apply...]}` (1..16) | 200 | 409 | `:79-107` |
| GET `/history?plugin_id=` | | 200 list | 400 | `:109-128` |
| GET `/provenance?plugin_id=` | optional filter | 200 array | 400 `invalid plugin id` | `:130-163` |
| GET `/probations?plugin_id=` | | 200 array | 400 | `:165-198` |
| GET `/probation-groups?group_id=&plugin_id=` | | 200 array (never null) | 400 `invalid probation group id`/`invalid plugin id` | `:200-247` |
| POST `/rollback` | `{"plugin_id","history_id"}` | **201** stage | 409 | `:249-273` |
| POST `/uninstall` | `{"plugin_id","force"?,"purge_data"?}` | 200 | 409 | `:275-299` |

All take the package-operations mutex (`:352-359`); errors are audited.

### 5.14 Trust, repositories, policies

| Route | Request | Success | Errors | Source |
| --- | --- | --- | --- | --- |
| GET `/api/plugin-trust` | | 200 keys | 500 | `app/api_plugin_packages.go:301-350` |
| POST `/api/plugin-trust` | `{"name","public_key","replaces"?,"scope"?:{plugin_ids?,permissions?,permissions_restricted?,execution_tiers?,stabilities?}}` (`app/plugin_package_types.go:214-227`) | **201** key | 400 | |
| DELETE `/api/plugin-trust` | body `{"id"}` | 200 `{"status":"revoked"}` | 400 | |
| GET `/api/plugin-repositories` | | 200 list | | `app/api_plugin_repositories.go:9-58` |
| POST `/api/plugin-repositories` | `{"id","name","metadata_url","targets_url","channel","root":<raw TUF root>}` (`app/plugin_repository_types.go:17-24`) | **201** | 400 | |
| DELETE `/api/plugin-repositories` | `{"id"}` | 200 `{"status":"deleted"}` | **409** | |
| GET `/catalog?repository_id=` | | 200 | **404** on any error | `:60-79` |
| POST `/refresh` | `{"repository_id"}` | 200 catalog | **502** | `:81-107` |
| POST `/stage` | `{"repository_id","plugin_id","version"?,"defer_relationships"?}` | **201** stage | **502** | `:109-135` |
| POST `/plan` | `{"repository_id","plugin_id","version"?}` | **201** plan | 409 | `:137-166` |
| GET `/updates` | | 200 | 500 | `:219-237` |
| GET `/api/plugin-repository-policies` | | 200 | | `:168-217` |
| PUT `/api/plugin-repository-policies` | `{"plugin_id","repository_id","channel","pinned_version"?,"hold"}` (`app/plugin_repository_policy.go:16-22`) | 200 policy | 409 | |
| DELETE `/api/plugin-repository-policies` | `{"plugin_id"}` | 200 `{"status":"deleted"}` | **404** | |

### 5.15 Audit, dead letters, secrets

- **GET `/api/plugin-audit?plugin_id=&limit=&before_id=`**
  (`app/api_plugin_audit.go:53-102`): db nil → 503; bad id/limit (1..500,
  default 100)/before_id → 400; 200 `{"limit":N,"logs":[{"id","plugin_id"?,"operation","actor","outcome","details":<raw or {"_invalid":true}>,"created_at"}]}`.
- **GET `/api/plugin-event-dead-letters?plugin_id=&limit=&before_id=`**
  (`app/api_plugin_events.go:21-61`): 200 array of maps (keys sorted):
  `attempts, created_at, delivery_id, id, last_error, max_attempts, payload,
  published_at, resource, schema_version, sequence, source_plugin, status,
  subscription, target_plugin, topic, updated_at`
  (`app/plugin_control_events.go:339-348`); limit 1..500 default 100.
- **POST `/retry`**, **`/discard`** body `{"plugin_id","delivery_id"}`
  (lower-cased; `veer_core` rejected) (`app/api_plugin_events.go:63-137`):
  retry 200 public-state map / 409; discard 404 not found, 409 not dead or
  changed, 200 `{"delivery_id","discarded":true,"plugin_id"}`. Audited.
- **`/api/plugin-secrets`** (`app/api_plugin_secrets.go:8-38`): non-GET
  needs admin first; pm nil or store error → 503; GET 200 status; POST
  rotates (body ignored), 409 on error, 200 result; audited.

---

## 6. Static WebUI serving

`app/api.go:21-22,222-238`.

- Embedded with `//go:embed web` (hidden/`_` files excluded); served from
  the `web` sub-tree at `/` via `http.FileServer(http.FS(...))`. Tree:
  `index.html`, `style.css`, `css/*.css` (7), `js/*.js` (15), `fonts/*.woff2`
  (6) + `LICENSE.txt` + `sources.json`. `web_e2e/`, `web_test/` are not
  embedded.
- `web_ui_enabled: false` → every non-API path 404 (API unaffected)
  (`app/config.go:300-305`).
- Any `/api/...` path that reaches `/` → 404.
- Headers: see §2.3; **no ETag, no Last-Modified** (embed FS mod-times are
  zero), no compression. `?v=` cache-busting query strings in
  `index.html:33,1244-1259` are ignored by the server.
- Go FileServer behaviours to reproduce or consciously drop: `/` serves
  `index.html`; `/index.html` → 301 to `./`; a directory path without slash
  → 301 adding `/`; **directories without index.html are listed** as an
  HTML `<pre>` listing (`/js/`, `/css/`, `/fonts/`); Range requests
  supported; Content-Type by extension (`.js` `text/javascript; charset=utf-8`,
  `.css` `text/css; charset=utf-8`, `.html` `text/html; charset=utf-8`,
  `.woff2` `font/woff2`, `.json` `application/json`, `.txt`
  `text/plain; charset=utf-8`). **UNSURE**: Go FileServer does not check
  the method, so `POST /` likely returns index.html with 200.
- Test hook: `TestBuildAPIHandlerCanDisableStaticWebUIOnly`.

---

## 7. Side effects summary

| Trigger | Effect | Sync? | Source |
| --- | --- | --- | --- |
| Rule/site/range/egress-NAT create/update/delete/toggle, rule batch | `pm.redistributeWorkers()` → full dataplane reconcile (new generation) | **synchronous** before the 200 | `app/procmgr.go:1125-1150` |
| Managed network, reservation, IPv6 assignment writes; `/reload-runtime`; `/repair` | `queueManagedNetworkRuntimeReload` → wakes reload loop (`status:"queued"`) or runs a targeted reload, fallback to queued redistribute | async (normally) | `app/api_managed_networks.go:397-457`, `app/procmgr.go:1518` |
| `/persist-bridge` | writes host interfaces config + backup, DB update, queued reload | sync file write | `app/api_managed_networks.go:595-655` |
| `/api/plugins/reload`, plugin state PUT/POST | plugin catalog apply / plugin reconcile then sync redistribute; audit | sync | `app/api.go:355-367`, `app/api_plugin_data.go:152-170` |
| Plugin resource writes, actions | commit SQLite, then runtime apply per `runtime_update`; publish `resource.changed` | sync | `app/api_plugin_data.go` |
| Package/trust/repo/policy/secret/dead-letter ops | package manager state, audit rows | sync | §5.13-5.15 |
| Stats GETs | mark kernel-stats demand, refresh stats cache | sync | `app/api.go:3898-3899` |
| Kernel runtime GET | may refresh shared snapshot | sync | `app/api.go:3179` |
| Dismiss note | in-memory set, snapshot invalidated | sync | `app/kernel_runtime_log.go:276` |
| Login/logout | revocation row, cookie | sync | §3.11 |
| Writes enter `pm.enterPluginChange()` gate | plugin changes serialised | — | `app/plugin_mutation_gate.go:107` |

---

## 8. What the WebUI reads (behaviour-relevant fields)

Request side (`app/web/js/core.js:378-433`, `app/web/js/auth.js:79-116`):
- Every call is `fetch(path, {credentials:'same-origin'})`; `apiCall` always
  sends `Content-Type: application/json` (also on GET/DELETE without body).
- Unsafe methods add `X-Veer-CSRF: <csrf_token>`; auto-refresh GETs add
  `X-Veer-Background: 1` unless the user was active.
- Plugin admin calls add `X-Veer-Plugin-Admin` from sessionStorage.
- Package upload posts the raw file to `/api/plugin-packages/stage`
  (`app/web/js/plugin_manager.js:5,773,805`).
- Legacy migration: a token in localStorage (`veer_token`/`forward_token`)
  is exchanged once via `POST /api/auth/login {"realm":"token","token":...}`;
  400/401/403 deletes it (`auth.js:149-179`).

Response side:
- **401** anywhere → login modal; reason from `X-Veer-Auth-Reason`
  (`auth.sessionEnded.<reason>` i18n keys). **403 with `code` `csrf` or
  `cross_origin`** → treated as logged out (`auth.js:96-116`). Any other
  non-2xx: message from `payload.error` (JSON parse failure tolerated);
  validation messages from `payload.issues[].message|scope` (§2.6).
- Every 2xx body is parsed with `resp.json()` — all success responses must
  be JSON (`core.js:415-433`).
- Login: `code` ∈ `invalid_credentials|insecure_channel|realm_disabled|unavailable`,
  `429` + `Retry-After` (`auth.js:328-339`); session view fields
  `authenticated, identity, csrf_token, session.expires_at,
  session.idle_timeout_seconds, refused, methods.{token,system}.{enabled,available,reason,default_user},
  transport.{secure,loopback}` (`auth.js:118-133,189-236`). Plain-text
  warning shown when token realm and `secure===false && !loopback`.
- `/api/kernel/runtime`: Egress-NAT tab and managed-network auto-NAT are
  **hidden** unless `available` is true or some `engines[].available` is
  true (`app/web/js/stats.js:2125-2176`); `dismissed_note_keys` read as array;
  `traffic_stats` (top level and per engine) drives pills.
- `/api/workers`: reads `binary_hash`, `workers[]` (`kind`, `index`,
  `status`, `binary_hash`, `last_error`, counts, `rules`/`ranges`/`egress_nats`)
  (`app/web/js/workers.js:300-378`); no pagination params sent.
- Stats lists: `page`, `page_size`, `total` (must be a number), `items[]`
  fields listed in §5.11 (`stats.js:2188-2296`); current-conns arrays.
- Rules: `kernel_eligible` false → "userspace only" hint (`rules.js:190`);
  `effective_engine`, `effective_kernel_engine`, `kernel_reason`,
  `fallback_reason`, `runtime_error`, `status` are displayed when present.
- Managed networks: `repair_recommended`/`repair_issues` show a repair
  prompt (`managed_networks.js:825`); runtime-status `pending`+`due_at`,
  `last_result`; candidates fields incl. `existing_reservation_id`,
  `ipv4_candidates`, `pve_vmid`, `status_message`.
- Plugin manager: `/api/plugin-admin/status` `configured`/`authorized`
  (`plugin_manager.js:459-482`); `catalog.runtime.remote_install_enabled`
  hides install UI (`plugin_manager.js:12-30`); plugins: `id`, `name`,
  `version`, `status`, `enabled`, `builtin`, `kind`, `stability`, `ui.entry`,
  `ui.page`, `asset_base_path` (must equal `/api/plugins/<encoded id>/assets/`
  exactly or plugin UI assets are refused, `plugins.js:2913-2919`),
  `runtime.attachments`, `hot_reload.update_available`.
- Generic status rendering accepts `running|stopped|error|draining|overridden|idle`
  and `enabled===false` (`core.js` `statusInfo`).

---

## 9. Discrepancies between docs/API.md and code

1. `/readyz` `status` can also be `error` and `reconciling`, not only
   `starting`/`ready` (`app/api.go:195-204`).
2. `GET /api/interfaces`: empty address lists are `null`, docs show `[]`.
3. Plugin resource create returns **201**, not 200; quota → 507.
4. `GET /api/plugins/veer_core/state` returns 403 (docs: "not supported").
5. Reservation DELETE returns `{"id":N}`, not `{"status":"deleted"}`.
6. With remote install disabled even **GET** `/api/plugin-trust`,
   `/api/plugin-repositories*`, `/api/plugin-repository-policies` are 403.
7. Unknown `/api/*` paths answer 404 without requiring credentials.
8. Any `Authorization` header (even non-Bearer) disables cookie auth for
   that request and counts as a failed attempt unless it is the right token.

---

## 10. Riskiest contracts and open questions

Risk ranking (highest first):

1. **Session ticket/CSRF/key compatibility** (§3.3): byte-exact HMAC input
   framing (`part\0` each), base64url-no-pad, `v:1` JSON, 32-byte key file
   creation via link, 15 s DB revocation reload — Go↔Rust tickets must
   interoperate across upgrade/rollback and hot restart.
2. **TLS/plain split on one port + plain-HTTP guard + trusted-proxy
   asymmetries** (§1.3, §1.4, §3.7): first-byte sniffing, 308 target
   choice via certificate `VerifyHostname`, relay detection via forwards to
   the panel port, `/healthz`/`/readyz` exemptions, rightmost-XFF walk,
   last-vs-first `X-Forwarded-Proto` handling.
3. **Go JSON/decoder semantics** (§2.4, §2.5): trailing newline, HTML
   escaping, `null` vs `[]` per endpoint, `omitempty`/`omitzero`, strict
   unknown-field rejection *with case-insensitive key matching*, plugin
   record canonical JSON (sorted keys, HTML-escaped, `UseNumber`) stored in
   SQLite and compared for no-op detection.
4. **Exact validation message strings and status selection by message**
   (§2.6): the UI translates by literal text; handlers choose 404 by text.
5. **System-account verification** (§3.8): yescrypt/sha-crypt/md5/bcrypt,
   pam_unix shadow-field rules, decoy hash timing, 2-slot concurrency, file
   reload cache, limiter reserve/release ordering.

Open questions (UNSURE): hot-restart listener sequencing (§1.1);
`/debug/pprof` replacement (§5.1); timestamp time zones in kernel-runtime
and managed-network reload views (§2.4); FileServer directory listings
and method-agnostic static serving (§6). Settled by 3d-3: IPv6 create keeps
the body's `enabled` (§5.9), the candidates and plugins arrays are never
`null` (§5.8, §5.12), and plugin asset types follow Go's
`mime.TypeByExtension` including the host's mime files on Linux (gohttp's
mime port reads them the same way).
