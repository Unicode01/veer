# Veer daemon: configuration, command line and process contracts

Scope: everything outside the HTTP API, IPC wire formats and BPF map layouts
that the Rust daemon must reproduce to replace `veer` in place: `config.json`,
the `veer` command line, hidden process modes, environment variables, files
under the install directory, signals, startup/shutdown order and log lines
that scripts or tests read. Citations are `file:line`. A bare file name is
under `internal/app/`; `store/`, `kernelcap/`, `netutil/`, `ipcsec/`,
`procrun/`, `managednet/`, `ipcmd/`, `tproxysetup/` are packages under
`internal/`; scripts (`deploy.sh`, `bootstrap.sh`, `release.sh`, `scripts/`)
are relative to the repo root. Items marked
**UNSURE** are inferred and need confirmation; items marked **Go runtime**
come from Go standard library / runtime behaviour, not from repo code.

Snapshot: branch `riir`, HEAD `d136a63`, Go module `go 1.26.11` (`go.mod:3`).

---

## 1. config.json

### 1.1 Loading (`loadConfig`, `config.go:80-175`)

Order of operations, all fatal on error (`run.go:124-127` logs
`load config: <err>` via `log.Fatalf`, exit 1):

1. Path = `--config` flag, default `config.json` relative to the working
   directory (`run.go:78`).
2. `os.Lstat`; a symlink is rejected: `config file must not be a symbolic link: <path>`
   (`config.go:81-87`); non-regular: `config path is not a regular file: <path>` (`config.go:88-90`).
3. **Side effect:** `chmod 0600` on the file before reading; failure ->
   `secure config permissions: <err>` (`config.go:91-93`). (CLI readers
   `tls`, `hot-restart check`, `plugin preflight`, `installPluginsDir` read the
   file *without* chmod or validation: `tls_cli.go:78-85`,
   `hot_restart_check_linux.go:80-96`, `plugin_preflight.go:99-110`, `cli_main.go:192-206`.)
4. `encoding/json.Unmarshal` into `Config` (`config.go:98-101`). Go semantics
   that the Rust parser must match (**Go runtime**):
   - unknown keys ignored (e.g. `plugins_isolation`, see 1.4);
   - key matching is **case-insensitive** (`"WEB_PORT"` sets `web_port`);
   - duplicate keys: last one wins;
   - `null` leaves the field at its zero value (int 0, string "", nil slice/map/pointer);
   - `[]` decodes to an empty *non-nil* slice (matters for `web_auth_realms`, 1.3);
   - int fields reject non-integer literals (`8080.0`, `8e3`) and out-of-range values with
     `json: cannot unmarshal number ... into Go struct field Config.<json name> of type int`;
   - invalid UTF-8 in strings is replaced with U+FFFD, not rejected;
   - trailing non-whitespace after the object is an error.
5. Normalization and validation (table 1.2), in the order of `config.go:102-173`.
6. Then `remoteManagementTokenWarnings` (log only, `run.go:128-130`) and the
   `experimental features enabled: a, b` line (`run.go:132-134`).

There is **no reload**: the config is read once at startup; no SIGHUP or
file watch (`grep loadConfig` hits only `run.go:124`). Every key therefore
takes effect on the next (hot or cold) restart. The few live behaviours are
listed in 1.5.

### 1.2 Top-level keys (Go `Config`, `config.go:37-78`)

"Default" is the effective value when the key is absent; "deploy" is what
`deploy.sh` writes for a new install (1.6). Validation errors are fatal at
startup with the exact message shown.

| JSON key | Go field / type | Default | Normalization / validation | Consumers |
|---|---|---|---|---|
| `web_port` | `WebPort int` | 8080 | `0` -> 8080 (`config.go:102-104`). Negative is kept in cfg but the listener uses 8080 (`api.go:601-612`); panel relay is off when `<=0` (`panel_relay.go:22`). >65535 fails at `net.Listen` -> `start api: ...` | api.go, panel_relay.go |
| `web_bind` | `WebBind string` | `127.0.0.1` | trim; strip one pair of `[...]`; empty -> `127.0.0.1` (`config.go:237-246`). Remote exposure = not `localhost`/`localhost.` and not a loopback IP literal (`api.go:615-628`) | api.go, api_tls.go:230, panel_relay.go |
| `web_ui_enabled` | `*bool` | true | `WebUIEnabled()` nil -> true (`config.go:300-305`); off -> `/` returns 404 (`api.go:222-233`) | api.go |
| `web_token` | `WebToken string` | — (required) | checked for whitespace/control chars **before** trim: `web_token must not contain whitespace or control characters` (`config.go:106-108,194-201`); then trimmed; empty -> `web_token must not be empty`; `change-me-to-a-secure-token` -> `web_token must not use the example placeholder value` (`config.go:114-121`) | api.go, web_auth.go |
| `web_token_sha256` | Rust only (after Go) | "" | trimmed, lowercased; must be 64 hex digits: `web_token_sha256 must be 64 hexadecimal digits (the SHA-256 of the token)`; with a non-empty `web_token`: `set either web_token or web_token_sha256, not both`; neither set -> `web_token must not be empty`; the hash of the placeholder is rejected. The daemon compares SHA-256 digests for both forms (`management_token.rs`) | api.rs, web_auth.rs |
| `web_tls` | `WebTLSSetting *bool` | **false** (absent = plain HTTP) | `WebTLSEnabled()` = set and true (`config.go:282-284`) | api.go:132, panel_relay.go, web_auth.go, tls_cli.go |
| `web_tls_cert_file` | `string` | "" | trimmed; must be set together with key: `web_tls_cert_file and web_tls_key_file must be set together` (`config.go:128-132`). Relative paths resolve against the working dir `.` (`api.go:134`, `api_tls.go:110-115`) | api_tls.go |
| `web_tls_key_file` | `string` | "" | as above | api_tls.go |
| `plugin_admin_token` | `string` | "" (admin API off) | if non-empty: same whitespace check (`config.go:109-113`); trimmed; placeholder `change-me-to-a-separate-plugin-admin-token` rejected; must differ from web_token: `plugin_admin_token must differ from web_token` (`config.go:122-127`). `PluginAdminAPIEnabled()` = non-empty (`config.go:361-363`) | api.go |
| `plugin_admin_token_sha256` | Rust only (after Go) | "" | as `web_token_sha256`; must differ from the web token in either form; enables the admin API like a non-empty `plugin_admin_token` | api.rs |
| `web_auth_realms` | `[]string` | `["token"]` when absent/null | if non-nil: empty -> `web_auth_realms must list at least one of "system", "token"`; each lower+trim, must be `system`/`token` else `web_auth_realms: unknown realm %q (use "system" or "token")`; dedup keeps order (`config_web_auth.go:27-44`); getter `config_web_auth.go:77-82` | web_auth.go |
| `web_session_idle_minutes` | `int` | 30 | negative -> error `web_session_idle_minutes and web_session_max_hours must not be negative`; 0 -> 30; clamp [1, 1440] (`config_web_auth.go:45-48`) | web_auth.go |
| `web_session_max_hours` | `int` | 12 | same check; 0 -> 12; clamp [1, 720] (`config_web_auth.go:45-49`) | web_auth.go |
| `web_admin_groups` | `*[]string` | `["sudo","wheel"]` when absent/null; `[]` = uid 0 only | each trimmed, `validSystemAccountName` (non-empty, <= max bytes, no `:` `,` `/` space/control, not starting `+`/`-`) else `web_admin_groups: invalid group name %q`; dedup (`config_web_auth.go:50-62`, `system_accounts.go:262-272`, getter `:107-112`) | web_auth.go |
| `web_root_login` | `*bool` | true | `WebRootLoginAllowed()` nil -> true (`config_web_auth.go:115-117`) | web_auth.go |
| `web_trusted_proxies` | `[]string` | [] | each trimmed, IP or CIDR else `web_trusted_proxies: empty entry` / `invalid prefix %q` / `invalid address %q` (`config_web_auth.go:63-71,120-139`) | web_auth.go |
| `max_workers` | `int` | 0 (auto) | negative -> 0 (`config.go:136-138`). At use: `<=0` -> `runtime.NumCPU()` (affinity mask), then minimum 3 (`procmgr.go:2657-2662`) | procmgr.go:1500,2838 |
| `drain_timeout_hours` | `int` | 24 | `0` -> 24 (`config.go:139-141`); negative kept = never force-stop draining workers (`procmgr.go:5300-5304`) | procmgr.go |
| `managed_network_auto_repair` | `*bool` | true | nil -> true (`config.go:293-298`) | procmgr_managed_network_reload.go |
| `plugins_enabled` | `*bool` | false | nil -> false (`config.go:307-312`). Also gates the repository refresh loop start (`procmgr.go:683-687`) | many plugin files |
| `plugins_dataplane_enabled` | `*bool` | false | nil -> false (`config.go:314-319`); TC plugin pipeline needs both (`kernel_runtime_linux.go:735`) | kernel/plugin runtime |
| `plugins_min_sandbox_level` | `string` | `full` | lower+trim; "" -> `full`; must be `none`/`minimal`/`partial`/`full` else `plugins_min_sandbox_level must be one of none, minimal, partial, full` (`config.go:143-149`, constants `plugin_runtime.go:76-79`) | plugin_control_process_linux.go |
| `plugins_require_signed_packages` | `*bool` | true | nil -> true (`config.go:335-340`) | plugin_package_publisher.go |
| `plugins_remote_install_enabled` | `bool` | false | `PluginExecEnabled()` = `!remote install` (mutually exclusive, `config.go:344-350`) | api_plugin_install_policy.go etc. |
| `plugins_dir` | `string` | `plugins` | trim; "" -> `plugins` (`config.go:142,365-371`, `plugin_runtime.go:18`). Relative to working dir in the daemon; CLI resolves it against the install dir (`cli_main.go:192-206`, `plugin_preflight.go:113-117`) | plugin runtime |
| `plugins_max_installed` | `int` | 128 | 0 -> 128; clamp [1, 1024] (`config.go:150,224-235`) | plugin_package_quota.go |
| `plugins_max_staged` | `int` | 32 | 0 -> 32; clamp [1, 256] (`config.go:151`) | plugin_package_quota.go |
| `plugins_storage_limit_mb` | `int` | 2048 | 0 -> 2048; clamp [256, 65536] (`config.go:152`) | plugin_package_quota.go |
| `plugins_repository_refresh_minutes` | `int` | 360 | 0 -> 360; clamp [15, 10080] (`config.go:153`) | plugin_repository_refresh.go |
| `plugins_resource_limits` | object (1.3.1) | all defaults | `normalizePluginResourceLimitConfig` (`plugin_resource_limits.go:125-180`) | plugin_resource_limits.go |
| `default_engine` | `string` | `auto` | lower+trim; "" -> `auto`; anything not `auto`/`userspace`/`kernel` **silently** -> `auto` (`config.go:168-171`, `dataplane.go:525-545`) | procmgr.go |
| `kernel_engine_order` | `[]string` | `["tc"]` | lower+trim; keep only `xdp`/`tc`, dedup; empty result -> `["tc"]` (`config.go:172`, `kernel_runtime.go:105-132`) | kernel_runtime_linux.go |
| `kernel_rules_map_limit` | `int` | 0 (adaptive) | negative -> 0 (`kernelcap/capacity.go:117-122`). Base 16384, adaptive max 262144 (`kernelcap/capacity.go:6-7`) | kernel runtime |
| `kernel_flows_map_limit` | `int` | 0 | negative -> 0 (`kernelcap/capacity.go:124-129`); base 262144 max 1048576 | kernel runtime |
| `kernel_tcp_established_idle_timeout_seconds` | `int64` | 0 (= mode `auto`) | must be in [0, 9223372036] else `kernel_tcp_established_idle_timeout_seconds must be between 0 and 9223372036` (`config.go:160-162,177-185`); >0 = mode `fixed` (`config.go:187-192`) | kernel runtime |
| `kernel_nat_ports_map_limit` | `KernelNATMapLimit int` | 0 | negative -> 0 (`kernelcap/capacity.go:131-136`); base 262144 max 1048576 | kernel runtime |
| `kernel_nat_port_min` | `int` | 20000 | `<=0` -> 20000; must be in [1024, 65535] else `kernel_nat_port_min must be within 1024-65535`; min<=max else `kernel_nat_port_min must be less than or equal to kernel_nat_port_max` (`netutil/nat.go:12-29`) | kernel runtime |
| `kernel_nat_port_max` | `int` | 65535 | `<=0` -> 65535; same range check `kernel_nat_port_max must be within 1024-65535` | kernel runtime |
| `kernel_tc_flow_cache` | `*bool` | true | precedence: top-level value; else legacy `experimental_features.kernel_tc_flow_cache` (after name normalization); else true (`config.go:262-273`) | kernel_runtime_linux.go:722 |
| `xdp_generic` | `*bool` | true | nil -> true; legacy `experimental_features.xdp_generic` is **ignored** (`config.go:275-291`) | kernel_runtime_xdp_linux.go, kernel_plugin_xdp_linux.go |
| `experimental_features` | `map[string]bool` | nil | names lower+trim, `-` and space -> `_`, collapse `__`, trim `_`; empty names dropped; empty map -> nil (`config.go:388-418`). Unknown names kept (they appear in the startup log line) | see 1.3.2 |
| `tags` | `[]string` | nil | none; served verbatim by `GET /api/tags` (nil -> `[]`) (`api.go:310-320`); copied into plugin staging config (`plugin_package_stage.go:407`) | api.go |

Derived/getter-only behaviours worth keeping identical:
`PluginMinimumSandboxLevel()` falls back to `full` (`config.go:321-333`);
`EnabledExperimentalFeatures()` returns sorted enabled names (`config.go:373-386`);
`WebSessionIdleTimeout()/WebSessionLifetime()` (`config_web_auth.go:88-102`).

### 1.3 Nested keys

#### 1.3.1 `plugins_resource_limits` (`plugin_resource_limits.go:43-70`, normalization `:125-180`)

Each value: `0` -> default, `< min` -> min, `> max` -> max (negative becomes min).

| key | default | min | max |
|---|---|---|---|
| `objects_per_plugin` | 16 | 1 | 128 |
| `capabilities_per_plugin` | 128 | 1 | 1024 |
| `programs_per_plugin` | 128 | 1 | 2048 |
| `maps_per_plugin` | 128 | 1 | 2048 |
| `hooks_per_plugin` | 128 | 1 | 1024 |
| `resources_per_plugin` | 64 | 1 | 1024 |
| `actions_per_plugin` | 64 | 1 | 1024 |
| `services_per_plugin` | 64 | 1 | 1024 |
| `virtual_interfaces_per_plugin` | 64 | 1 | 1024 |
| `instructions_per_program` | 262144 | 4096 | 1000000 |
| `instructions_per_plugin` | 1048576 | 4096 | 16000000 |
| `map_memory_mb` | 64 | 1 | 16384 |
| `plugin_map_memory_mb` | 256 | 1 | 32768 |
| `global_map_memory_mb` | 1024 | 1 | 65536 |
| `plugin_database_mb` | 256 | 1 | 16384 |
| `global_database_mb` | 2048 | 1 | 65536 |
| `blob_objects_per_plugin` | 1024 | 1 | 65536 |
| `blob_object_mb` | 64 | 1 | 4096 |
| `plugin_blob_mb` | 256 | 1 | 65536 |
| `global_blob_mb` | 2048 | 1 | 262144 |
| `plugin_file_mb` | 4096 | 1 | 1048576 |
| `global_file_mb` | 16384 | 1 | 4194304 |
| `control_memory_mb` | 512 | 32 | 16384 |
| `global_control_memory_mb` | 2048 | 32 | 65536 |
| `control_process_memory_mb` | 224 | 16 | 16384 |
| `control_pids` | 64 | 1 | 4096 |
| `global_control_pids` | 512 | 1 | 65536 |
| `control_cpu_percent` | 200 | 10 | 6400 |

Cross-checks after clamping, each fatal with message
`plugins_resource_limits.<a> cannot exceed <b>` (`plugin_resource_limits.go:152-178`):
`instructions_per_program <= instructions_per_plugin`,
`map_memory_mb <= plugin_map_memory_mb <= global_map_memory_mb`,
`plugin_database_mb <= global_database_mb`,
`blob_object_mb <= plugin_blob_mb <= global_blob_mb`,
`plugin_file_mb <= global_file_mb`,
`control_memory_mb <= global_control_memory_mb`,
`control_process_memory_mb <= control_memory_mb`,
`control_pids <= global_control_pids`.
The normalized MB values are published in bytes as `PluginResourceLimits`
(`plugin_resource_limits.go:72-99,182+`), an API concern.

#### 1.3.2 `experimental_features` names (`config.go:13-35`)

| name | effect | read at |
|---|---|---|
| `bridge_xdp` | bridge XDP path | 1 site (`grep ExperimentalFeatureEnabled`) |
| `kernel_traffic_stats` | folded `.rodata` load setting of the TC/XDP objects; changes the object hash used for hot-restart compatibility (`kernel_runtime_hotrestart_linux.go:398-415`); read by `hot-restart check` (`hot_restart_check_linux.go:95`) | kernel_runtime_linux.go:729 + 5 more |
| `kernel_tc_diag` | TC diagnostics | kernel_runtime_linux.go:730 |
| `kernel_tc_diag_verbose` | implies `kernel_tc_diag` (`kernel_runtime_linux.go:739-741`) | :731 |
| `kernel_tc_redirect_neigh_fast` | TC neigh fast path; can disable flow cache | :732, :745 |
| `kernel_tc_prepared_l2` | experimental path; appends `; kernel_tc_prepared_l2 experimental path enabled` to availability reason | :733, :840 |
| `kernel_tc_reply_l2_cache` | experimental path; can disable flow cache | :734, :843 |
| `kernel_tc_legacy_attach` | force legacy TC attach | :737 |
| `xdp_plugin_no_tc_fallback` | XDP plugin hooks in generic mode ignoring tc_fallback (not written by deploy) | kernel_plugin_xdp_*.go |
| `kernel_tc_flow_cache` | **deprecated alias** of top-level `kernel_tc_flow_cache` (`config.go:33-35,269-271`) | config.go |
| `xdp_generic` | **deprecated, ignored** by the daemon; deploy drops it (`config.go:275-279`, `deploy.sh:1596-1601`) | — |

### 1.4 Deprecated / removed keys

| key | status |
|---|---|
| `plugins_isolation` | Removed from `Config` in `532c255` (native plugins); the daemon ignores it, but `config.example.json:19` and the deploy defaults (`deploy.sh:1508`) still write `true`. Keep accepting it silently. The only key ever removed from `config.go` (checked across `git log` of the file). |
| `experimental_features.kernel_tc_flow_cache` | Legacy alias, honoured when top-level absent (above). deploy moves it to top level (`deploy.sh:1588-1594`). |
| `experimental_features.xdp_generic` | Ignored; deploy deletes it. |

### 1.5 Live vs restart

All keys: **restart required** (hot restart suffices). Live exceptions:

- Contents of `web_tls_cert_file` / `web_tls_key_file`: re-stat at most every
  30 s on a TLS handshake (size+mtime stamp) and reloaded; a broken pair keeps
  the old one with log `web TLS: reload <file>: <err>; keeping the previous certificate`;
  success logs `web TLS: reloaded <file> (sha256 <fp>)` (`api_tls.go:321-394`).
  The self-signed cert is *not* reloaded (`veer tls regenerate` says restart).
- `plugins_dir` contents are watched (plugin catalog watch/hot reload), but
  the path itself is startup-only (plugin doc).
- Keys that change hot-restart compatibility: `experimental_features.kernel_traffic_stats`
  (object settings tag), `kernel_*_map_limit` (a preserved map smaller than the
  desired capacity is rejected unless allowed, `kernel_runtime_hotrestart_linux.go:934-938`).
  `veer hot-restart check` reports this before a restart.

### 1.6 How deploy.sh writes config.json (`deploy.sh:1326-1675`)

`sync_config_file <path> 127.0.0.1` runs an embedded Python block (extracted
and exercised by `scripts/verify-deploy-config-policy.py`, which asserts the
hardcoded defaults equal `config.example.json` except the two tokens,
`verify-deploy-config-policy.py:110-114`).

1. `hardcoded_defaults` (`deploy.sh:1490-1566`) = exactly `config.example.json`
   content and order (incl. `plugins_isolation: true`, all 26 resource limits,
   8 experimental features false, `tags: []`).
2. Overlaid by `config.example.json` next to deploy.sh if present (`:1568-1570`).
3. Overrides: `web_bind` default 127.0.0.1; `web_ui_enabled` true;
   `web_tls` = **true for a new file, false for an existing one** without the
   key (`:1575`); `web_auth_realms` = `["system","token"]` new / `["token"]`
   existing without the key (`:1579`); port and tokens from env (`:1580-1582`).
4. For every default key: explicit env (`WEB_BIND`, `WEB_UI_ENABLED`, `WEB_TLS`,
   `WEB_AUTH_REALMS`, `WEB_PORT`, `WEB_TOKEN`, `PLUGIN_ADMIN_TOKEN`, explicit =
   variable was set at all, `deploy.sh:94-107`) wins; else existing value; a
   `null` existing value is replaced by the default (`:1446-1467`). Type checks
   on existing `web_*` keys (`:1398-1424`).
5. Migrations: legacy `experimental_features.kernel_tc_flow_cache` popped and
   copied to top level only if top level was absent; `experimental_features.xdp_generic`
   popped (`:1588-1601`).
6. Policy: `web_token` non-empty, not the placeholder; `plugin_admin_token != web_token`;
   no whitespace/control chars; remote bind (`bind_exposes_remote_clients`,
   same rule as `api.go:615`) requires >=24-char tokens only for a first
   remote exposure or a changed token (`:1605-1665`).
7. Keys of the existing file not in defaults are appended (`:1667-1669`);
   written with `json.dump(indent=2, ensure_ascii=False)` + `\n` (`:1671-1673`).
8. `load_config_runtime_values` reads back `web_bind`, `web_ui_enabled`,
   `web_tls`, `web_auth_realms`, `web_port`, `web_token`, `plugins_dir`
   (`:1677-1701`).
9. After Go (Rust daemon): a new file keeps each token as `*_sha256` in the
   place of the plaintext member (an empty `plugin_admin_token` stays as is);
   an existing file keeps the form it has, and `WEB_TOKEN=`/`PLUGIN_ADMIN_TOKEN=`
   replace a stored hash with the hash of the new token. Length and
   placeholder checks apply to plaintext only; `plugin_admin_token != web_token`
   compares digests. The token is printed once at the end of a new install
   on a terminal; `load_config_runtime_values` reports `*_HASHED` instead of
   a token it cannot read. bootstrap.sh reads `plugins_enabled` and `plugins_dir`
   (`bootstrap.sh:1382-1411`).

Consequence: deployed configs normally contain every key with explicit
values; the daemon defaults matter mostly for hand-written/old configs and the
test harnesses.

---

## 2. Command line

### 2.1 Dispatch (`run.go:49-119`)

1. `applySecureProcessUmask()` -> `umask(077)` for **every** invocation,
   CLI included (`run.go:50`, `process_security_linux.go:7-9`).
2. Subcommand handlers are tried in order on `os.Args[1]` (exact match, first
   argument only): `help`/`version` (`cli_main.go:33-61`), `plugin`, `kfuncs`,
   `hot-restart`, `tls` (`run.go:51-70`).
3. A handled subcommand that returns an error prints
   `veer <command>: <err>` to stderr (no timestamp) and exits **1**
   (`cli_main.go:150-156`). `<command>` is the literal `help`/`version` for
   the info commands, else `plugin`/`kfuncs`/`hot-restart`/`tls`.
4. Otherwise Go `flag` parses the daemon flags (below). Any positional
   argument left -> stderr `veer: unknown command "<arg>"`, blank line, usage,
   exit **2** (`run.go:82-88`).

Flag syntax is Go `flag` package (**Go runtime**): `-name`, `--name`,
`-name=value`, `--name value`; bool flags only as `--name` or
`--name=true|false` (a separate `true` becomes a positional); parsing stops at
the first non-flag or `--`; `--id` is parsed with base prefix (`0x10`).
Top-level (`flag.CommandLine`, ExitOnError): `-h`/`--help` prints the veer
usage (custom `flag.Usage`, `run.go:80`) to stderr and exits **0**; an
unknown flag prints `flag provided but not defined: -x` + usage to stderr and
exits **2**. Subcommand FlagSets use `ContinueOnError` with output = stderr:
`-h` prints `Usage of <set name>:` + defaults to stderr and exits **0**
(`cliFlagError`, `cli_main.go:142-147`); an unknown flag prints the flag
error and usage, then `veer <cmd>: flag provided but not defined: -x`, exit 1.

### 2.2 Top-level usage text (`cli_main.go:17-30`, printed by `veer help` to stdout)

```
Usage:
  veer [--config FILE]     run the Veer daemon (the installed service does this)
  veer plugin <command>    plugin development, packaging, state backup and repositories
  veer kfuncs <command>    optional kernel helper module status and rebuild
  veer hot-restart check   tell whether the next hot restart keeps kernel NAT state
  veer tls <command>       panel certificate fingerprint and renewal
  veer version [--json]    show build information
  veer help                show this help

Run "veer plugin help", "veer kfuncs help", "veer hot-restart help" or
"veer tls help" for command details.
```

`veer help <anything>` ignores the rest. The Rust daemon adds the line
`  veer token <command>     the API key as SHA-256 only or renewed, and read-only keys`
after `veer tls` and names `"veer token help"` in the last sentence (2.9);
the CLI corpus test expects that text wherever Go printed the usage.

### 2.3 Daemon flags (`run.go:72-78`)

| flag | type / default | meaning |
|---|---|---|
| `--config FILE` | string, `config.json` | config path (relative to cwd) |
| `--worker` | bool | hidden: rule worker (3.1) |
| `--range-worker` | bool | hidden: range worker |
| `--shared-proxy` | bool | hidden: shared HTTP/HTTPS/QUIC proxy |
| `--plugin-process-keeper` | bool | hidden: legacy keeper entry (3.2) |
| `--id N` | int, 0 | worker slot index |
| `--sock PATH` | string, "" | control socket path |

Mode precedence: keeper, worker, range-worker, shared-proxy, daemon
(`run.go:90-119`). Missing `--sock` -> `log.Fatal` `worker mode requires --sock`
/ `range-worker mode requires --sock` / `shared-proxy mode requires --sock`
(timestamped, exit 1). Keeper failure -> `plugin process keeper: <err>` exit 1.

### 2.4 `veer version [--json]` (`cli_main.go:41-139`)

Extra argument -> `veer version: unexpected argument "<x>"` exit 1.
JSON (2-space indent, trailing newline), struct `cli_main.go:63-72`:

| key | type | omitempty | source |
|---|---|---|---|
| `revision` | string | yes | `vcs.revision` build setting |
| `modified` | bool | yes | `vcs.modified == "true"` |
| `commit_time` | string | yes | `vcs.time` |
| `build_id` | string | yes | `-ldflags -X main.buildNonce=<32 hex>` (`release.sh:364-366`) |
| `go_version` | string | **no** | `runtime.Version()` |
| `platform` | string | no | `GOOS/GOARCH` |
| `kernel_helper` | bool | no | built with `-tags veer_kfuncs` (`kernel_module_linux.go:34`, `kernel_module_disabled.go:11`) |
| `module_version` | string | yes | `debug.ReadBuildInfo().Main.Version` unless `(devel)` |

Text: `veer <label>` where label = module version if it matches
`^v\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$`, else 12-char revision (+`-dirty`), else
module version, else `devel`; then lines `  revision:       `, `  commit time:    `,
`  build id:       `, `  go:             <ver> <os/arch>`,
`  kernel helper:  yes (veer kfuncs status)|no` (`cli_main.go:104-139`).
No script parses it (grep). The Rust build must decide what `go_version`
holds (**UNSURE**: keep key with a Rust toolchain string?).

### 2.5 `veer hot-restart` (`hot_restart_cli.go`)

- `veer hot-restart` alone -> usage to stderr, error `hot-restart subcommand is required`;
  `help|-h|--help` -> usage to stdout, exit 0; unknown ->
  `unknown hot-restart subcommand "<x>"` (`:82-105`). Usage text `:107-120`.
- `veer hot-restart check [--json] [--install-dir DIR] [--config FILE] [--no-inherit-stats]` (`:122-157`)
  - `--install-dir` default = directory of `os.Executable()` (symlinks resolved),
    else `filepath.Abs(value)` (`kernel_module_cli.go:59-69`).
  - `--config` default `<install-dir>/config.json`; missing config is a note,
    not an error (`hot_restart_check_linux.go:57-65`); parsed without
    validation, only `kernel_traffic_stats` is used (`:80-96`).
  - Errors: non-Linux `hot restart is Linux-only`; non-root
    `run as root: the check reads the daemon's BPF maps` (`hot_restart_check_linux.go:46-48`).
  - Side effect: sets `VEER_RUNTIME_STATE_DIR=<install-dir>/.kernel-state` in
    its own env if neither runtime-state env var is set (`:51-55`).
  - **Exit 0 for every verdict**; non-zero only on error.
- JSON schema (`hot_restart_cli.go:26-72`):
  `{verdict: "hot"|"cold"|"none"|"unknown", config?: str, traffic_stats: bool, notes?: [str],
  engines: [{engine: "tc"|"xdp", source: "running"|"pinned"|"none", pid?: int, path?: str,
  verdict, reason?, notes?, maps?: [{name, from?, compatible: bool, copied?: bool, reason?,
  preserved?: {type, key_size, value_size, max_entries, flags}, current?: {...}}]}]}`.
  Overall verdict: any engine cold -> cold; else any unknown -> unknown; else any hot -> hot; else none (`:161-176`).
- Text (`:205-250`): `config:   <path> (kernel_traffic_stats on|off)`,
  `note:     ...`, per engine `%-9s` `tc:`/`xdp:` + source (`running daemon, pid N` /
  `pinned handoff in <dir>` / `nothing to preserve`), map lines
  `  %-12s  %-34s %s` with status `ok`/`copy`/`INCOMPATIBLE`, `  => <verdict>[: reason]`,
  and finally **`verdict:  <summary>`** where summary starts with
  `hot - `, `cold - `, `nothing pinned - `, `unknown - ` (`:178-189`).
- **Parsed by** `bootstrap.sh:1348-1373`: runs
  `veer-linux-<arch> hot-restart check --install-dir ${INSTALL_DIR:-/opt/veer} [--no-inherit-stats]`
  capturing `2>&1`; non-zero exit -> warning with the last output line; extracts
  `sed -n 's/^verdict: *\([a-z]*\).*/\1/p'` and switches on `hot`, `cold`, `nothing`, other.
  Integration test also uses `--json` (`hot_restart_check_integration_linux_test.go:37-70`).

### 2.6 `veer kfuncs` (`kernel_module_cli.go`, `kernel_module_install.go`)

- Dispatch like hot-restart: `kfuncs subcommand is required`, `unknown kfuncs subcommand %q` (`:15-40`); usage `:42-57`.
- `veer kfuncs status [--json] [--install-dir DIR]` (`:88-179`). Linux only
  (`kernel helper modules are Linux-only`). Reads `/proc/sys/kernel/osrelease`
  (must match `[0-9][A-Za-z0-9._+-]{0,63}`, `kernel_module_install.go:37-62`),
  module path `<dir>/kernel/<release>/veer_kfuncs.ko` (`:64-66`), loaded module
  from `/sys/module/veer_kfuncs/{version,srcversion}` (`:166,209-218`).
  JSON keys (`kernel_module_cli.go:71-86`): `binary_support`, `kernel_release`,
  `install_dir`, `module_path`, `module_installed`, `installed_version?`,
  `installed_srcversion?`, `other_module_releases` (always array), `loaded`,
  `loaded_version?`, `loaded_srcversion?`, `loaded_matches_installed?` (bool ptr),
  `next_step?`. Text labels: `binary support:   `, `running kernel:   `,
  `module:           `, `installed:        `, `other kernels:    `, `loaded:           `,
  `same sources:     `, `next step:        ` (`:160-177`). Exit 0 unless error.
- `veer kfuncs build [--kernel RELEASE] [--kdir DIR] [--vmlinux-btf FILE] [--install-dir DIR] [--force]`
  (`kernel_module_cli.go:181-205`, `kernel_module_install.go:423-505`): requires
  helper support (`this binary was built without veer_kfuncs support; rebuild Veer with VEER_BUILD_KERNEL_MODULE=1`),
  euid 0 (`must run as root: ...`), `sh make modinfo readelf` in PATH; extracts
  embedded source to `$TMPDIR/veer-kfuncs-build-*`, runs `sh build.sh` with
  `os.Environ()` minus `KDIR=`/`VMLINUX_BTF=` plus `KDIR=<kdir>` and optional
  `VMLINUX_BTF=` (`:343-358,384-391`). stdout lines: `building veer_kfuncs.ko for kernel <rel> with <kdir>`,
  `installed <path>`, a load hint or `Veer loads it after the host boots kernel <rel>`,
  or `<dest> is already installed; pass --force to rebuild it`.
  Used by `bootstrap.sh:1294` (`kfuncs build --install-dir <deploy dir>`) and
  printed as advice by `release.sh:385`, `deploy.sh:2201`.

### 2.7 `veer tls` (`tls_cli.go`)

- Subcommands `fingerprint`, `regenerate`, `help|-h|--help`; errors
  `tls subcommand is required`, `unknown tls subcommand %q` (`:14-39`); usage `:41-54`.
- Both read `<install-dir>/config.json` (or `--config`) raw, no validation;
  read error is returned as-is; JSON error `<path>: <err>` (`:62-87`).
- `veer tls fingerprint [--json] [--install-dir DIR] [--config FILE]` (`:89-136`):
  cert = `web_tls_cert_file` resolved against install dir, else
  `<install-dir>/tls/panel.crt`. Missing self-signed ->
  `<path> does not exist yet: the panel creates it when it starts with web_tls on`.
  Text: one line, SHA-256 of the DER as **uppercase hex pairs joined by `:`**
  (`api_tls.go:286-296`); if web_tls is off, stderr
  `note: web_tls is off in <config>, so the panel serves plain HTTP and not this certificate`.
  JSON keys: `web_tls`, `certificate`, `self_signed`, `sha256`, `not_after` (RFC3339 UTC),
  `dns_names`, `ip_addresses` (Go map -> keys sorted alphabetically).
  **Parsed by** `deploy.sh:2144` (`tls fingerprint --install-dir`, stdout captured, stderr dropped).
- `veer tls regenerate [--install-dir DIR] [--config FILE]` (`:138-158`): refuses
  when `web_tls_cert_file` set (`<config> sets web_tls_cert_file; replace that certificate instead`);
  writes a new self-signed pair, stdout = fingerprint, stderr
  `wrote <cert>; restart the service to serve it`.

### 2.8 `veer plugin` (`plugin_package_cli.go:39-110`)

No subcommand -> usage to stderr + `plugin subcommand is required`; unknown ->
usage + `unknown plugin subcommand %q`; `help|-h|--help` -> usage on stdout.
All successful outputs below are JSON with 2-space indent via
`writePluginPackageCLIJSON` (`plugin_package_cli.go:661-665`) unless stated.

| subcommand | flags | output / notes |
|---|---|---|
| `init` | `--id` (req), `--name`, `--kind control\|pipeline\|ui` (default `control`), `--directory`, `--sdk-include`, `--sdk-crate`, `--force` (`plugin_developer_cli.go:169-178`) | JSON `{plugin_id, kind, directory, files, next_commands}` (`:270-276`) |
| `lint` / `test` | `--source` (req), `--os` (GOOS), `--architecture` (GOARCH), `--kernel`, `--format json\|text` (default json) (`:279-303`) | JSON `pluginDeveloperLintResult` (`:37-55`) or text `Plugin: ...`, check lines, `Control API ABI: N` / `Contract SHA-256: ...` (`:419-453`) |
| `contract` | `--check FILE` \| `--output FILE`, `--force` (`:94-167`) | no flag: canonical contract JSON to stdout; else `{status: current\|compatible\|written, version, control_api_abi, sha256, control_methods, path?}`. Usage text advertises `--types-output FILE` but **no such flag exists** (`plugin_package_cli.go:95`) |
| `build` | `--source`, `--output-dir` (default `build`), `--architectures` (default GOARCH; `amd64,arm64,arm` or `all`), `--clang` (default `clang`), `--force`, repeatable `--source-file`, `--include`, `--cflag` (`:471-484`) | JSON `pluginBuildResult` (`:78-83`) |
| `pack` | `--source` (req), `--output` (default `<id>-<version>.tar.gz`), `--force` (`plugin_package_cli.go:112-140`) | JSON `{plugin_id, version, archive, archive_sha256, bytes}` (`:31-37`) |
| `backup` | `--output` (req), `--database` (default `forward.db`), `--plugins-dir` (default `plugins`), `--force` (`plugin_state_backup.go:58-92`) | JSON `{archive, archive_sha256, bytes, files, created_at}` (`:43-49`) |
| `restore` | exactly one of `--archive FILE`, `--status`, `--retry`, `--cancel`; `--database`, `--plugins-dir` (`plugin_state_restore.go:97-140`) | stage: `{id, archive_sha256, database_path, plugins_root, journal_path, restart_required}`; manage: `{id?, phase?, last_error?, pending, retry_staged?, cancelled?}` (`:72-88`). Applied by the daemon at next startup (4.1 step 3) |
| `keygen` | `--private-key`, `--public-key` (both req) | writes PKCS#8 PEM (0600) and base64 key + `\n` (0644, chmod after create); JSON `{signer_id, public_key, private_key_file, public_key_file}` (`plugin_package_cli.go:142-177`) |
| `sign` | `--archive`, `--private-key` (req), `--output` (`.veerpkg`, default derived), `--force` | JSON `{plugin_id, version, archive_sha256, signer_id, public_key, package, bytes}` (`:179-230`) |
| `verify` | `--package`, `--public-key` (req) | JSON `{verified: true, plugin_id, version, archive_sha256, signer_id, package, bytes}` (`:232-298`) |
| `repository init\|add\|revoke\|publish\|rotate-key\|status` | `--directory` everywhere; `add --archive --channel stable\|preview`; `revoke --plugin --version --channel --reason`; `rotate-key --role root\|targets\|snapshot\|timestamp` (`plugin_repository_cli.go:85-120,122-534`) | JSON results (`:206,260,277,333,349,380,405,534`); workspace lock `.repository.lock` (`plugin_repository_lock.go:11`) |
| `preflight` | `--json`, `--install-dir`, `--config` (`plugin_preflight.go:60-91`) | see below |

`backup` and `restore` call `applyInstallStateDefaults` (`cli_main.go:162-188`):
if `--database` was not given and `./forward.db` does not exist, but
`<dir of os.Executable()>/forward.db` is a regular file, they switch to it and
to the install's `plugins_dir` (read from its `config.json`, relative ->
install dir) and print to **stderr**
`using the Veer install in <dir> (pass --database and --plugins-dir to override)`.

`veer plugin preflight [--json] [--install-dir DIR] [--config FILE]`
(`plugin_preflight.go`):
- Reads the config raw (no validation, no chmod); missing config ->
  verdict ok + note `no config at <path>; plugins are off by default` (`:97-103`).
  Parse error -> `read config <path>: <err>`.
- `plugins_dir` relative -> `<install-dir>/<dir>`; plugins off -> note
  `plugins_enabled is off; installed plugins do not run`, empty list (`:113-122`).
- Loads the plugin catalog from the dir and classifies every non-builtin plugin
  (`:125-179`): `blocked/control_script` (manifest `control.main` set),
  `warning/catalog_error`, `blocked/no_library` (no `control.library` build for
  the host triple), `blocked/no_worker` (no embedded worker for the triple and
  no `<install-dir>/veer-plugin-worker`, `:208-216`), else `ok`.
- JSON (`:37-58`): `{verdict: "ok"|"blocked", config?, plugins_enabled, plugins_dir?,
  host_triple?, worker, notes?, plugins: [{id, version?, dir?, status: ok|blocked|warning,
  problem?: control_script|no_library|no_worker|catalog_error, reason?}]}`; `plugins` is
  always an array. Exit 0 even when blocked.
- Text (`:218-262`): `config:   ...`, `note:     ...`, `worker:   yes|none (host <triple>)`,
  `  %-8s  <id> <version>[: reason]` (status `BLOCKED` uppercased), and
  `verdict:  ok - every installed plugin can run on this version` or
  `verdict:  blocked - N installed plugin(s) cannot run on this version`.
- **Parsed by** `check_installed_plugins` in `deploy.sh`: the new binary, which
  waits beside the old one as `${INSTALL_DIR}/veer.next.$$`, is run as
  `plugin preflight --json --install-dir ${INSTALL_DIR} --config ${INSTALL_DIR}/config.json`
  with **stdout and stderr merged** (`2>&1`) into one string that Python
  `json.loads`. Any stray stderr output (a log line from catalog loading, the
  `using the Veer install` notice, a warning) breaks the deploy. Non-zero exit
  -> deploy fails (or warns with `VEER_ALLOW_INCOMPATIBLE_PLUGINS=1`) printing the
  last output line. Fields read: `plugins_dir`, `plugins[].{status,problem,dir,id,version,reason}`.
  argv asserted by `scripts/verify-platform-behavior.py:358-361`.

### 2.9 `veer token` (Rust only, `token_cli.rs`)

- Subcommands `hash`, `reset`, `help|-h|--help`; errors `token subcommand is required`,
  `unknown token subcommand %q`. Both take `--install-dir DIR` (default: the
  binary's directory) and `--config FILE` (default `<install-dir>/config.json`).
- `create NAME`, `list` and `revoke NAME|ID` (read-only keys, 2026-12-23) are
  API commands: they go through `api.sock` and take `--install-dir`, `--socket`
  and `--json` (`api_cli/token_keys.rs`). The rest of this section is about
  `hash` and `reset`.
- Both edit the file in place: only the token members change (replaced, or
  inserted after the web token, indented like it), the result must pass the
  daemon's validation before it replaces the file (temporary file, rename,
  mode 0600). Neither signals the daemon: stderr says to restart the service.
- `veer token hash`: the config must load first; each non-empty `web_token` /
  `plugin_admin_token` becomes `web_token_sha256` / `plugin_admin_token_sha256`;
  stdout one line `<plain key> -> <hash key>` per token; none left: stderr
  `<path> keeps no plaintext token; nothing to do`, exit 0.
- `veer token reset [--web] [--plugin-admin]`: at least one flag
  (`choose the token to reset: --web, --plugin-admin or both`); a config with
  both forms of a token is refused; a new 32-character [A-Za-z0-9] token per
  flag, stored as its hash; stdout `<plain key>: <token>` per token.

---

## 3. Hidden process modes and child processes

All children are started with `exec.Command(os.Executable(), ...)`, so the
argv[0] is the resolved executable path. **Go runtime:** on Linux
`os.Executable()` reads `/proc/self/exe` and strips a trailing ` (deleted)`,
so after `deploy.sh` replaces `/opt/veer/veer` (`install -m 755`,
`deploy.sh:1957`) a still-running old daemon starts children from the **new**
file. Rust's `std::env::current_exe()` does not strip ` (deleted)`.

### 3.1 Userspace workers (started by the daemon)

| mode | argv | started at | env / cwd / fds | entry |
|---|---|---|---|---|
| rule worker | `<exe> --worker --id <N> --sock <sock>` | `procmgr.go:3414-3418` | full daemon env and cwd inherited; stdout/stderr = daemon's; `Setpgid: true` (`procrun/procattr_linux.go:9-11`) | `worker.go:335` |
| range worker | `<exe> --range-worker --id <N> --sock <sock>` | `procmgr.go:3655-3659` | same | `range_worker.go:108` |
| shared proxy | `<exe> --shared-proxy --sock <sock>` | `procmgr.go:3806-3809` | same (no `--id`) | `shared_proxy.go:29` |

`<sock>` = `<dir of exe>/.forward-run/forward-ctl.sock` (4.3). Worker
behaviour relevant to process contracts:
- Own signal handling: SIGINT/SIGTERM -> close IPC, stop listeners, exit 0
  (`worker.go:336,388-398`; `range_worker.go:109`; `shared_proxy.go:30`).
- Dial the socket, retry every 2 s forever (`worker.go:556-579`); register with
  `{"type":"register"|"register_range"|"register_proxy", "worker_index", "binary_hash"}`
  (`worker.go:576`, `range_worker.go:349`, `shared_proxy.go:198`).
- `binary_hash` = lowercase hex SHA-256 of the executable file read at process
  start (`run.go:29-47` in `computeBinaryHash`, worker `worker.go:338`). A
  `config` message carrying a different `binary_hash` makes the worker drain:
  close listeners, answer `status: "draining"`, exit 0 when connections reach 0
  (logs `worker[N]: binary update detected, closing listeners for new worker`,
  `worker[N]: binary upgraded and connections drained, exiting`) (`worker.go:526-604`).
- Stop: daemon sends `stop` on IPC, waits 3 s, then SIGKILL (`procmgr.go:4040-4072`).
- Not killed by systemd on restart: `KillMode=process` (`deploy.sh:493`) and own process group.

Mixed-version consequence: during a deploy window the running Go daemon can
spawn `--worker`/`--range-worker`/`--shared-proxy` from the new (Rust) file,
which must then speak the Go daemon's IPC; preserved Go workers reconnect to
the Rust daemon and drain on hash mismatch.

### 3.2 `--plugin-process-keeper` (legacy keeper entry)

- Current daemons never start it; they run the plugin worker binary with
  argv[0] `veer-process-keeper`, cwd `/`, env `pluginExecEnvironment()`, fd 3 =
  socketpair end, `Setpgid` (`plugin_process_keeper_linux.go:31-60`).
- Daemons v0.2.0 .. v0.3.1 (tags containing `5e6e8a2` but not `b647c85`)
  started keepers as `<their exe path> --plugin-process-keeper` with env
  `PATH=/usr/sbin:/usr/bin:/sbin:/bin LANG=C LC_ALL=C`, cwd `/`, fd 3 = socket
  (`git show b647c85 -- internal/app/plugin_process_keeper_linux.go`). After an
  upgrade replaced that path, the new binary receives this argv. It must
  `execve(<plugin worker>, ["veer-process-keeper"], pluginExecEnvironment())`
  keeping fd 3 (`plugin_process_keeper_linux.go:247-258`). Runs before config
  load, so cwd `/` is fine. Failure: `plugin process keeper: <err>` exit 1.

### 3.3 Other children (for completeness)

| child | argv / env | cite |
|---|---|---|
| native plugin worker | argv `["veer-plugin-worker", <group>]`, env `VEER_PLUGIN_WORKER_FD=3` + `LANG`,`LC_ALL`,`TZ`,`PATH` if set in daemon env, fd 3 socket, `Pdeathsig=SIGKILL`, `Setpgid`, stderr piped | `plugin_native_worker_linux.go:24-62` |
| worker binary location | `$VEER_PLUGIN_WORKER`; else embedded `pluginworker/<triple>/veer-plugin-worker` via memfd, or written to `<exe dir>/.veer-plugin-worker/`, `/var/lib/veer/plugin-worker/`, `$TMPDIR/veer-plugin-worker/` as `veer-plugin-worker-<sha256[:8] hex>` (0700); else `<exe dir>/veer-plugin-worker` | `plugin_native_instance.go:131-150`, `plugin_native_worker_embed.go:31-93` |
| plugin host exec / managed processes | env exactly `PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LANG=C`, `LC_ALL=C`; `{config}` in args -> `<dir>/config`; `Setpgid`, group SIGKILL on cancel | `plugin_control_exec_linux.go:10-35`, `plugin_process_keeper_linux.go:34-37,76` |
| `ip`, `iptables`, `ethtool`, ... | looked up via `PATH` | `ipcmd/ipcmd.go:127`, `tproxysetup/setup_linux.go:249`, `kernel_runtime_xdp_linux.go:2266` |

---

## 4. Process behaviour

### 4.1 Startup sequence (`run.go:121-191`)

Log lines are Go `log` default format (4.6). Phase timing lines are
`startup: <phase> completed in <dur> (total=<dur>)` with Go `Duration.String`
rounded to ms (`run.go:20-27`).

1. `load config` (1.1); then each `security warning: <msg>` (tokens shorter
   than 24 runes while bind is remote, `config.go:203-222`); phase line;
   `experimental features enabled: <sorted, comma+space>` if any.
2. `plugin state restore recovery`: `recoverPendingPluginStateRestore("forward.db", cfg.PluginsDir)`
   applies a staged `veer plugin restore` from `<abs forward.db>.veer-restore.json`
   (`plugin_state_restore.go:330-360`); logs `plugin state restore <id> applied` or
   `plugin state restore <id> was rolled back: <err>`; error fatal
   `recover plugin state restore: <err>`.
3. `init db`: `initDB("forward.db")` (relative to cwd): pre-create `forward.db`
   0600 with `O_EXCL`, refuse symlinks, open SQLite with
   `_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_txlock=immediate`,
   migrate schema, re-secure `forward.db`, `-wal`, `-shm` (`store/db.go:469-530`).
   Fatal `init db: <err>`.
4. Optional kernel module (only `-tags veer_kfuncs` builds):
   `startOptionalKernelModule()` (`kernel_module_linux.go:177-301`); failure is
   not fatal: `optional kernel module: using base dataplane: <detail>`
   (detail `not installed` when no module for any kernel, `kernel_module_install.go:128-154`).
   Success logs `optional kernel module: handoff ABI v1 ready`.
5. `binary hash: <sha256 hex of own executable>` (`run.go:162-163`).
6. `init process manager` = `newProcessManager` (`procmgr.go:569-691`):
   a. create control socket (4.3) — fatal on error;
   b. recover plugin package state, pending plugin resource migrations (fatal),
      pending plugin net transactions (non-fatal: `plugin network recovery incomplete; affected resources remain fenced: <err>`);
   c. build manager, kernel runtime (`newKernelRuleRuntime(cfg)`), plugin control
      runtime; plugin secret store + migration (fatal `initialize plugin secret store`/`migrate plugin secrets`);
   d. plugin dataplane runtime;
   e. load userspace worker handoff `<sock dir>/userspace-workers.json` only when the
      hot-restart marker exists, else delete it (`userspace_hotrestart_linux.go:113-140`);
      logs `userspace worker handoff: loaded N preserved process(es)` or
      `userspace worker handoff unavailable: <err>`;
   f. `kernel dataplane ready (default_engine=<e>): <reason> | <profile fields>` or
      `kernel dataplane unavailable (default_engine=<e>): ...` (`procmgr.go:670-678`);
   g. start goroutines: monitor, managed-runtime reload, redistribute, plugin
      repository refresh (only if `plugins_enabled`), netlink monitor.
7. `startup: beginning initial dataplane reconcile`; `pm.redistributeWorkers()`
   (kernel adoption of preserved maps happens here; see 4.5 log lines); phase line.
8. `plugin runtime reconcile`; then `releasePluginMapHandoff()` drops unclaimed
   plugin state maps; `startAccepting()` stops unclaimed preserved workers and
   starts the control-socket accept loop (`procmgr.go:693-696`).
9. `start api` (`api.go:129-168`): TLS setup with base dir `.` if `web_tls`,
   else `SECURITY WARNING: management API <addr> is exposed over plaintext HTTP; ...`
   when bind is remote; session key `./auth/session.key`; `web login: ...` lines
   (`web_auth.go:758-772`); listen; log
   `web server listening on <addr>` or
   `web server listening on <addr> over HTTPS (certificate sha256 <fp>); plain HTTP only from this host`.
   Fatal `start api: <err>`.
10. `pm.setReady(true)` — `/readyz` can now return 200 (readiness also needs a
    clean applied generation, `procmgr.go:500-547`). There is **no sd_notify**
    (unit is `Type=simple`, `deploy.sh:480`; no `NOTIFY_SOCKET` use in code);
    deploy.sh polls `http://<bind>:<port>/readyz` with curl/wget/python every
    loop until `READY_TIMEOUT_SECONDS` (default 120) (`deploy.sh:849-900,2014-2030`),
    always over plain HTTP (local plain HTTP stays allowed with TLS on, `api_listener.go:15-33`).

The API port is not open until steps 1-8 finish; the IPC socket exists from step 6a.

### 4.2 Signals and shutdown

| signal | daemon behaviour | cite |
|---|---|---|
| SIGTERM, SIGINT **after** step 10 | graceful shutdown below; exit 0 | `run.go:193-207` |
| SIGTERM, SIGINT **during** steps 1-10 | not yet handled: **Go runtime** default = process killed by the signal, no cleanup, no state handoff | `run.go:193` placement |
| second SIGTERM/SIGINT during shutdown | swallowed (NotifyContext stays registered until `stopSignals` runs at return) | `run.go:193-194` |
| SIGHUP | not handled: **Go runtime** default terminates the process (no reload) | — |
| SIGUSR1/SIGUSR2 | **Go runtime**: caught and ignored | — |
| SIGQUIT | **Go runtime**: goroutine dump to stderr, exit 2 | — |
| SIGPIPE | **Go runtime**: broken pipe on fd 1/2 kills the process; on other fds the write returns EPIPE | — |
| SIGKILL | systemd after `TimeoutStopSec` (default 90 s, not set in unit) | `deploy.sh:472-524` |

Graceful shutdown order:
1. `shutting down...`; `setReady(false)`.
2. HTTP server `Shutdown` with 15 s timeout; on error `http server shutdown: <err>` then `Close` (`run.go:18,199-206`).
3. `pm.stopAll()` (`procmgr.go:4852-4957`), each step logged as
   `shutdown: <step>` / `shutdown: <step> complete (<dur>)` / `shutdown: <step> failed after <dur>: <err>`
   (`procmgr.go:4959-4970`):
   `beginShutdown`, mark plugin package probations clean, stop netlink monitor,
   `stop ipv6 assignment runtime`, `stop managed network runtime`,
   `hand off plugin state maps`, `stop plugin runtime`,
   (if marker) hand off plugin processes, `stop plugin control runtime`,
   (if handed off) `release cgroups for handed-off plugin processes`,
   `stop kernel runtime` (pins maps and writes metadata when the marker exists),
   `close control listener`, remove the socket and the `.forward-run` dir if empty
   (`ipcsec/ipc_security_linux.go:44-53`);
   with marker: write `userspace-workers.json` and detach active workers
   (`shutdown: detaching N active userspace worker process(es) for hot restart`);
   else stop them (`shutdown: stopping N worker process(es)`);
   `shutdown: waiting for background loops` (2 s cap).
4. Deferred (LIFO): `stopSignals`, `closeKernelModule()` (unload only when this
   daemon loaded it, no successor lease, and no marker; `kernel_module_linux.go:254-296`),
   `db.Close()`.

Fatal errors (`log.Fatal*`) exit 1 without running defers. Under systemd
`Restart=always`, `RestartSec=3` (`deploy.sh:491-492`).

### 4.3 Files and directories

Two anchors: **cwd** (the service sets `WorkingDirectory=${INSTALL_DIR}`,
`deploy.sh:481`; OpenRC `directory=`, `:544`) and **exe dir** (directory of
`os.Executable()`). Permissions: effective mode = literal & ~077 because of
the process umask unless the code chmods explicitly.

| path | anchor | created by / mode | purpose | cite |
|---|---|---|---|---|
| `config.json` | cwd (`--config`) | operator/deploy; daemon chmods 0600 | config | `config.go:91` |
| `forward.db`, `-wal`, `-shm` | cwd | daemon 0600 | SQLite (WAL) | `store/db.go:469-530`, `run.go:149` |
| `forward.db.veer-secrets.key` | next to the abs DB path (`PRAGMA database_list`) | daemon, 0700 parent, temp `.veer-secrets-*` + rename | plugin secret keyring | `plugin_secrets.go:28,69-110,140,219-222` |
| `forward.db.veer-restore.json`, `.veer-restore-<id>[-name]` | DB dir | `veer plugin restore` | pending restore journal/stage | `plugin_state_restore.go:26-27,151,265,339` |
| `plugins/` (= `plugins_dir`) | cwd if relative | operator/deploy/plugin manager | installed plugins | `plugin_runtime.go:18` |
| `plugins.veer-state/` (`<plugins_dir>` + `.veer-state`) | same | plugin manager, 0700 | provenance/, trust/, trust-rotations/, repository-policies/, blobs, binaries, batches | `plugin_package_types.go:14`, `plugin_blob_store.go:119`, `plugin_process_binaries.go:126` |
| `tls/panel.crt` (0644), `tls/panel.key` (0600), dir 0700 | cwd (`.`) | daemon when `web_tls` and no cert file; temp `.<name>.tmp-*` + rename; P-256 ECDSA (Rust since 2026-12: P-384; existing P-256 kept), 10-year validity, CN `Veer panel[ <hostname>]`, SANs localhost, hostname, 127.0.0.1, ::1, bind, interface IPs | panel TLS | `api_tls.go:31-38,77-189,198-280` |
| `auth/session.key` (32 random bytes, 0600, dir 0700) | cwd | daemon; temp `.session.key-*`, `link()` so the first creator wins | web session signing key | `web_auth.go:47-49,169-215` |
| `.forward-run/` (0700) and `.forward-run/forward-ctl.sock` (0600) | exe dir | daemon; stale socket removed first | worker IPC socket | `ipcsec/ipc_security_linux.go:15-42` |
| `.forward-run/userspace-workers.json` (0600, must be euid-owned, no group/other bits, <=1 MiB) | exe dir | daemon on hot-restart shutdown | worker handoff `{format_version:1, owner_pid, created_at, workers:[{kind,index,pid,start_ticks,binary_hash?}]}` | `userspace_hotrestart.go:12-37`, `userspace_hotrestart_linux.go:17-140` |
| `.kernel-state/` (default runtime state root) | `$VEER_RUNTIME_STATE_DIR`, else dir of the marker + `/.kernel-state`, else exe dir + `/.kernel-state`, else `$TMPDIR/forward-kernel-state` | daemon, dirs 0755 literal | `hot-restart/<engine>/meta.json`, `runtime/<engine>/meta.json` (engines `tc`, `xdp`, `plugin-maps`), `plugin-processes/handoff.json` | `kernel_runtime_hotrestart_linux.go:509-612`, `plugin_map_handoff_linux.go:38`, `plugin_process_handoff_linux.go:68-69` |
| `/sys/fs/bpf/forward/hot-restart/<engine>/{<map>,programs/<prog>}` | `$VEER_BPF_STATE_DIR` else `/sys/fs/bpf/forward` | daemon | pinned maps/programs for handoff | `kernel_runtime_hotrestart_linux.go:509-549` |
| `.hot-restart-kernel`, `.hot-restart-kernel.skip-stats` | path from env marker | **deploy.sh** creates before restart, removes after readyz | hot restart request / skip stats map | `deploy.sh:133-134,1985-1991,2016-2017`; `kernel_runtime_hotrestart_linux.go:31,483-507` |
| `kernel/<release>/veer_kfuncs.ko` | exe dir | deploy / `kfuncs build`; must be root-owned, regular, no g/o write | optional module | `kernel_module_linux.go:148-175` |
| `/run/veer-kfuncs/{lock,init.lock,owner.json}` (dir 0700, files 0600) | absolute | daemon | module lease (flock SH), init mutex (flock EX), loader identity `{boot,instance}` | `kernel_module_linux.go:213-317` |
| `.veer-plugin-worker/veer-plugin-worker-<hash>` | exe dir | daemon when memfd exec is denied | extracted plugin worker | `plugin_native_worker_embed.go:62-93` |
| `$TMPDIR/veer-plugin-processes-<euid>/<pid>-*` | TMPDIR | daemon 0700 | managed process config dirs | `plugin_control_process_linux.go:13-35` |
| `$TMPDIR/veer-plugin-catalog-*` | TMPDIR | daemon | plugin catalog snapshots | `plugin_hot_reload.go:82,231` |
| cgroup v2: `<delegated root>/veer-main-<pid>`, `veer-plugins-<pid>/<plugin>`, `veer-handoff/<owner>` | `/sys/fs/cgroup` + `/proc/self/cgroup` | daemon moves itself and children into `veer-main-<pid>` before enabling controllers | plugin resource limits | `plugin_host_sandbox_linux.go:17-18,32-188`, `plugin_process_handoff_linux.go:27,250-264` |

No PID file and no single-instance lock: a second daemon would unlink and
re-create the control socket (`ipcsec/ipc_security_linux.go:30`).

Files owned by deploy.sh (the daemon does not read them, except the marker):
`veer` (0755), `forward -> veer` symlink, `veer.rollback`, `config.json.rollback` (0600),
`.plugins.rollback/`, `.plugins.next.<pid>/`, `veer.next.<pid>`, `.firewall-pending`,
`kernel/<rel>/veer_kfuncs.ko.rollback`, `veer-runtime-prepare`, `veer-openrc-launch`,
`/usr/local/bin/veer -> ${INSTALL_DIR}/veer` (`deploy.sh:133-162,383,438-458,527-537,932-956,1957,2032-2045`).
Host files touched by the daemon (other docs): `/etc/network/interfaces`
(managed bridges, `managednet/persist_bridge_linux.go:51-87`), `/proc/sys/net/...`
sysctls, `/etc/{passwd,shadow,group}` (read, `system_accounts.go:33-35`),
`/run/netns`, `/var/run/netns`.

### 4.4 Hot restart contract (process level)

- Request: the *stopping* daemon checks `os.Stat(<marker>)` where marker =
  `$VEER_HOT_RESTART_MARKER` (else `$FORWARD_HOT_RESTART_MARKER`) at shutdown
  (`kernel_runtime_hotrestart_linux.go:387-389,483-490`, `managed_network_runtime_linux.go:17-28`).
  The *starting* daemon uses the same check to adopt state and to keep the
  kfuncs module (`kernel_module_linux.go:182`).
- deploy.sh: create marker (and `.skip-stats` for `--no-inherit-stats`),
  `systemctl restart veer` (stop then start, same unit env), wait for readyz,
  delete markers (`deploy.sh:1984-2017`). On failure `rollback_update` stops the
  new daemon **with the marker still present**, restores the old binary/config
  and restarts (`deploy.sh:1744-1812`): the new daemon must hand state back to
  the previous version (Rust -> Go).
- Hand-off artefacts: bpffs pins + `meta.json` (format 1 strict object hash or
  format 2 ABI compat token, owner pid/start ticks, `kernel_runtime_hotrestart_linux.go:23-120,424-481`);
  `userspace-workers.json`; `plugin-processes/handoff.json` + `veer-handoff` cgroup;
  plugin state maps (`plugin-maps` engine); detached worker processes; keepers
  reachable on abstract sockets `@<name>` (`plugin_process_keeper_linux.go:221-245`);
  the loaded kfuncs module and its lease dir.
- Integration tests restart the daemon with `FORWARD_HOT_RESTART_MARKER`,
  `FORWARD_BPF_STATE_DIR`, `FORWARD_RUNTIME_STATE_DIR`,
  `FORWARD_KERNEL_MAINTENANCE_INTERVAL_MS` (legacy names), `--config <path>`,
  cwd = work dir, stop with SIGTERM to every process in the tree then SIGKILL
  after 5 s (`managed_network_integration_linux_test.go:786-822`,
  `dataplane_perf_linux_test.go:3102-3132`).

### 4.5 Log lines read by tests or scripts

Format: Go `log` defaults, no prefix/flags change anywhere (`grep log.Set*` empty):
`YYYY/MM/DD HH:MM:SS <message>\n` on **stderr** (journal under systemd,
`deploy.sh:513-515`; `/var/log/veer.log` under OpenRC, `:548-549`). Workers
share the daemon's stdout/stderr.

| substring | producer | consumer |
|---|---|---|
| `kernel dataplane hot restart: adopting pinned tc maps=` | `kernel_runtime_linux.go:1351` | `hot_restart_check_integration_linux_test.go:59`, `kernel_nat_peer_integration_linux_test.go:501`, `churn_soak_integration_linux_test.go:295` |
| `(cold restart)` (absence asserted) | `kernel_runtime_linux.go:1286,1299,1312,1390`; xdp `kernel_runtime_xdp_linux.go:662-732` | same tests `:60`, `:296` |
| `preserved tc handoff is incompatible, abandoning handoff and falling back to fresh maps (cold restart)` | `kernel_runtime_linux.go:1299` | `hot_restart_check_integration_linux_test.go:88` |
| `verdict:  <word>` (CLI stdout) | `hot_restart_cli.go:249` | `bootstrap.sh:1366` |
| fingerprint line (CLI stdout) | `tls_cli.go:131` | `deploy.sh:2144` |
| preflight JSON (CLI stdout+stderr) | `plugin_preflight.go:84-88` | `deploy.sh:1150-1169` |

Other startup/shutdown lines (4.1, 4.2) are human-facing; keep text stable
anyway (operators grep journals; memory notes reference `startup:` timings).

### 4.6 Resource limits and runtime implicit behaviour

- umask 077 at process start for all modes (`process_security_linux.go:7-9`);
  units also set `UMask=0077` (`deploy.sh:470,494,550`).
- **Go runtime** (>=1.19): raises the RLIMIT_NOFILE soft limit to the hard
  limit at startup; exec'd children get the original soft limit back
  (**UNSURE** for the exact Go version semantics; irrelevant under the unit's
  `LimitNOFILE=65535`, `deploy.sh:517`). Userspace listener budget =
  `RLIMIT_NOFILE.cur/8` when that is below 1024 (`userspace_limits_linux.go:7-16`).
- `RLIMIT_MEMLOCK` is only reported (`kernel_runtime_linux.go:2113-2126`);
  the unit sets `LimitMEMLOCK=infinity`.
- `max_workers=0` uses Go `runtime.NumCPU()` = CPUs in the affinity mask
  (ignores cgroup CPU quota). Rust `available_parallelism()` honours cgroup
  quota: a difference for `max_workers: 0` (`procmgr.go:2657-2662`).
- Unit capabilities, `ProtectSystem=strict`, `ReadWritePaths` list
  (`deploy.sh:497-511`) bound where the daemon may write: `${INSTALL_DIR}`,
  runtime/bpf state dirs, `/etc/network`, `/run/netns`, `/run/veer-kfuncs`,
  `/tmp` (PrivateTmp), `/sys/fs/bpf`, `/sys/fs/cgroup`; `Delegate=yes`.

---

## 5. Environment variables

### 5.1 Read by the Go binary (non-test code)

`preferredEnvironmentValue(primary, legacy)`: if `primary` is **set** (even to
"") its trimmed value wins; else the trimmed legacy value (`runtime_env.go:8-13`).

| variable | legacy alias | default | effect | cite |
|---|---|---|---|---|
| `VEER_HOT_RESTART_MARKER` | `FORWARD_HOT_RESTART_MARKER` | unset = never preserve | path whose existence requests hot-restart preservation/adoption; `<marker>.skip-stats` skips the stats map | `kernel_runtime_hotrestart_linux.go:24,27,31,387-507` |
| `VEER_BPF_STATE_DIR` | `FORWARD_BPF_STATE_DIR` | `/sys/fs/bpf/forward` | bpffs root for pins | `:25,28,30,509-515` |
| `VEER_RUNTIME_STATE_DIR` | `FORWARD_RUNTIME_STATE_DIR` | see 4.3 `.kernel-state` chain | metadata/handoff root; set by `hot-restart check` for itself | `:26,29,517-528`, `hot_restart_check_linux.go:51-55` |
| `VEER_KERNEL_MAINTENANCE_INTERVAL_MS` | `FORWARD_KERNEL_MAINTENANCE_INTERVAL_MS` | 10000 ms | kernel maintenance tick; non-integer or <=0 ignored | `procmgr.go:85,110-111,224-234` |
| `VEER_HOST_MOUNT_NAMESPACE` | — | unset = current ns | path of the host mount namespace (unit sets `/proc/1/ns/mnt`) for plugin host mount operations; must be an mnt ns | `plugin_control_mountns_linux.go:14-34`, `deploy.sh:485` |
| `VEER_PLUGIN_WORKER` | — | unset | explicit plugin worker executable | `plugin_native_worker.go:14`, `plugin_native_instance.go:131-136` |
| `TMPDIR` (implicit, `os.TempDir`) | — | `/tmp` | temp roots in 4.3 and CLI work dirs | `plugin_control_process_linux.go:14`, `plugin_native_worker_embed.go:91`, `kernel_runtime_hotrestart_linux.go:527` |
| `PATH` (implicit, `exec.LookPath`) | — | — | finds `ip`, `iptables`, `ethtool`, `sh`, `make`, ... | 3.3 |
| `LANG`, `LC_ALL`, `TZ`, `PATH` | — | — | copied to the plugin worker env if non-empty | `plugin_native_worker_linux.go:54-62` |
| `SystemRoot` | — | — | Windows-only plugin exec env | `plugin_control_exec_windows.go:9-15` |

Set for children: `VEER_PLUGIN_WORKER_FD=3` (plugin worker),
`KDIR`, `VMLINUX_BTF` (kfuncs build), the fixed `PATH/LANG/LC_ALL` triple
(plugin exec and keepers). Rule/range/proxy workers inherit the whole env.

### 5.2 Script-side variables that shape the daemon's environment

| variable | where | effect on daemon |
|---|---|---|
| `INSTALL_DIR` (default `/opt/veer`) | deploy.sh:115 | cwd, exe dir, marker path `${INSTALL_DIR}/.hot-restart-kernel` |
| `VEER_BPF_STATE_DIR` / `FORWARD_BPF_STATE_DIR` | deploy.sh:131 | written into unit as both names (`:483,487`) |
| `VEER_RUNTIME_STATE_DIR` / `FORWARD_RUNTIME_STATE_DIR` | deploy.sh:132 | written into unit as both names (`:484,488`) |
| `WEB_BIND`, `WEB_UI_ENABLED`, `WEB_PORT`, `WEB_TLS`, `WEB_AUTH_REALMS`, `WEB_TOKEN`, `PLUGIN_ADMIN_TOKEN` | deploy.sh:94-129 | config.json values (1.6) |
| `READY_TIMEOUT_SECONDS`, `VEER_INSTALL_PLUGINS`, `VEER_PLUGIN_BUNDLE_PATH`, `VEER_ALLOW_INCOMPATIBLE_PLUGINS`, `VEER_SERVICE_MANAGER`, `VEER_INSTALL_KERNEL_MODULE`, `VEER_LINK_CLI`, `VEER_CLI_LINK_DIR` | deploy.sh:53-66,118-153 | deploy behaviour only |
| `VEER_OPENRC_CGROUP` | OpenRC launcher (`deploy.sh:530-535,582`) | launcher moves itself into `<group>/veer-app-<pid>` before exec |
| `VEER_KFUNCS_SUPPORT`, `VEER_BUILD_KERNEL_MODULE`, `VEER_BUILD_PLUGIN_BUNDLE` | release.sh:20-21,139 | build tags (`veer_kfuncs`) / bundle |

The unit always sets both `VEER_*` and `FORWARD_*` for marker/bpf/runtime
(`deploy.sh:482-488,553-558`), so either name family alone must work.

---

## 6. Counts

- config: 40 top-level keys (`config.go:38-77`), 26 `plugins_resource_limits`
  keys, 9 experimental feature names + 2 legacy experimental aliases, 1
  removed-but-written key (`plugins_isolation`).
- CLI: 7 top-level entries (daemon, plugin, kfuncs, hot-restart, tls, version,
  help); `plugin` 14 subcommands (incl. help) + 6 `repository` subcommands;
  `kfuncs` 2, `hot-restart` 1, `tls` 2 (each + help); 4 hidden modes plus
  `--id`, `--sock`, `--config`.
- Env: 10 explicit names read by Go (4 VEER/FORWARD pairs, `VEER_HOST_MOUNT_NAMESPACE`,
  `VEER_PLUGIN_WORKER`) plus implicit `TMPDIR`, `PATH`, pass-through
  `LANG/LC_ALL/TZ`.
