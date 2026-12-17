# Persistent storage contracts

Inventory of everything the Go daemon keeps on disk, written for the Rust
rewrite. The rewrite must open an existing installation in place, and the Go
binary must still open it after a rollback (deploy.sh never backs up
`forward.db`, see `deploy.sh:1744-1800`, so whatever the Rust binary wrote is
what the Go binary gets).

Conventions:

- Paths are relative to the daemon's working directory, which systemd sets to
  the install directory (`deploy.sh:481`, default `/opt/veer`). The daemon
  opens `forward.db` and `config.json` by relative path (`internal/app/run.go:78`,
  `internal/app/run.go:149`).
- `file:line` refers to the Go tree at `d136a63` (branch `riir`).
- **UNSURE** marks things not confirmed by reading code or running it.
- The process umask is `0077` on Linux (`internal/app/process_security_linux.go:7-9`),
  so every "0644"/"0755" create below ends up 0600/0700 unless the code
  chmods explicitly afterwards.

---

## 1. On-disk layout at a glance

| Path (default) | Kind | Owner code | Section |
|---|---|---|---|
| `forward.db`, `forward.db-wal`, `forward.db-shm` | SQLite (WAL) | `internal/store/db.go:469` | 2 |
| `forward.db.veer-secrets.key` | JSON keyring (AES-256 keys) | `internal/app/plugin_secrets.go:28,87` | 3.1 |
| `forward.db.veer-restore.json` | restore journal | `internal/app/plugin_state_restore.go:25` | 4.13 |
| `.veer-restore-<id>/`, `.veer-restore-<id>-<item>-{candidate,backup}` | restore staging | `internal/app/plugin_state_restore.go:26,264,320-328` | 4.13 |
| `auth/session.key` | 32 raw bytes | `internal/app/web_auth.go:47-49,169` | 3.5 |
| `tls/panel.crt`, `tls/panel.key` | PEM | `internal/app/api_tls.go:32-34` | 3.6 |
| `plugins/` (`plugins_dir`) | installed plugin trees | `internal/app/plugin_runtime.go:18` | 4.1 |
| `plugins.veer-state/` | plugin package/blob/binary state | `internal/app/plugin_package_types.go:14` | 4.2 |
| `.kernel-state/` (`VEER_RUNTIME_STATE_DIR`) | hot-restart / runtime metadata JSON | `internal/app/kernel_runtime_hotrestart_linux.go:517-528` | 5.1 |
| `/sys/fs/bpf/forward/` (`VEER_BPF_STATE_DIR`) | bpffs pins | `internal/app/kernel_runtime_hotrestart_linux.go:509-515` | 5.1 |
| `.hot-restart-kernel`, `.hot-restart-kernel.skip-stats` | marker files (deploy.sh) | `deploy.sh:133-134` | 5.2 |
| `.forward-run/forward-ctl.sock`, `.forward-run/userspace-workers.json` | IPC socket, worker handoff | `internal/ipcsec/ipc_security_linux.go:16-29`, `internal/app/userspace_hotrestart.go:14,39-44` | 5.3 |
| `kernel/<release>/<module>.ko` | optional kernel module | `internal/app/kernel_module_install.go:18-20,64-66` | 5.5 |
| `/run/veer-kfuncs/{lock,init.lock,owner.json}` | module lease | `internal/app/kernel_module_linux.go:178,223,232,307` | 5.5 |
| `.veer-plugin-worker/veer-plugin-worker-<hash>` | extracted worker binary (fallback) | `internal/app/plugin_native_worker_embed.go:62-98` | 5.6 |
| `$TMPDIR/veer-plugin-processes-<euid>/<pid>-*/config` | plugin process private config | `internal/app/plugin_control_process_linux.go:13-19`, `internal/app/plugin_control_process.go:454-461` | 5.6 |
| `config.json` | read only by the daemon | `internal/app/run.go:124` | 5.7 |

---

## 2. SQLite database `forward.db`

### 2.1 Driver and how it is opened

- Driver: `modernc.org/sqlite v1.46.1` (pure-Go SQLite), registered as
  `"sqlite"` (`go.mod`, `internal/store/db.go:12-13`).
- DSN (`internal/store/db.go:473`):
  `forward.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_txlock=immediate`
  - `journal_mode=WAL` (persistent in the file header once set).
  - `busy_timeout=5000` ms, applied to every pooled connection
    (`dbBusyTimeoutMillis`, `internal/store/db.go:17`).
  - `_txlock=immediate`: every `db.Begin()` issues `BEGIN IMMEDIATE`
    (`internal/store/db.go:18`). Statements run outside a transaction are
    autocommit.
  - No other PRAGMA is set: `foreign_keys` stays off (no foreign keys exist
    anyway), `synchronous` is the driver default (**UNSURE**: FULL in
    modernc's build), `wal_autocheckpoint` default (1000 pages), no
    `user_version`. A repo-wide grep finds no other `PRAGMA` on the main DB.
- Connection pool: `database/sql` defaults; `SetMaxOpenConns`/
  `SetMaxIdleConns`/`SetConnMaxLifetime` are never called on the main DB
  (only on the restore validator, `internal/app/plugin_state_restore.go:916`).
  So: unbounded open connections, 2 idle.
- File hardening before and after open, `secureSQLiteDatabaseFiles`
  (`internal/store/db.go:500-542`):
  - rejects empty paths and `file:`/`?` URI paths; `:memory:` is exempt;
  - if `forward.db` does not exist it is created `O_CREATE|O_EXCL` mode
    0600 before SQLite touches it;
  - for `forward.db`, `-wal`, `-shm`: refuse symlinks and non-regular files,
    `chmod 0600` (second pass runs after migrations so the WAL/SHM created
    by SQLite are fixed too, `internal/store/db.go:493`).
- Callers that open the database:
  - daemon: `initDB("forward.db")` (`internal/app/run.go:149`), closed by
    `defer db.Close()` after shutdown (`internal/app/run.go:153`);
  - CLI `veer plugin backup` opens the **live** database with the same
    `initDB`, i.e. it also runs the schema migration (`internal/app/plugin_state_backup.go:98`);
  - restore validation opens a staged copy without pragmas, `query_only=ON`,
    `MaxOpenConns=1` (`internal/app/plugin_state_restore.go:906-937`), and
    a second plain handle for envelope checks (`internal/app/plugin_state_restore.go:939-986`).
- The secret key path is derived from the open handle:
  `PRAGMA database_list`, row `main`, made absolute, plus
  `.veer-secrets.key` (`internal/app/plugin_secrets.go:108-132`, `:87`).

### 2.2 Migration procedure (`InitDB`)

There are no versioned migrations and no `user_version`. `InitDB`
(`internal/store/db.go:469-498`) reconciles the file against three
declarative lists, each step idempotent and autocommit (no enclosing
transaction):

1. **Tables and columns** — for every entry of `Schema`
   (`internal/store/db.go:42-273`), `EnsureTable` (`:545-576`):
   - `CREATE TABLE IF NOT EXISTS <t> (<all columns with their type/default text>)`;
   - read existing column names with `PRAGMA table_info(<t>)` (`:579-599`);
   - for each declared column missing by **name**:
     `ALTER TABLE <t> ADD COLUMN <name> <type_and_default>`, then log
     `db migrate: added column <table>.<column>` (`:568-572`).
   - Iteration is over a Go **map**, so table order is random per start
     (`:482`). Nothing may depend on table creation order.
   - Column types/defaults of existing columns are never compared or
     changed; extra columns are ignored; nothing is ever dropped or renamed.
   - Because ALTER appends, column order differs between fresh and upgraded
     databases. All queries use explicit column lists (never `SELECT *`), and
     the Rust code must do the same.
2. **Plain indexes** — `EnsureIndexes(SchemaIndexes)` (`:601-626`): looks
   up `sqlite_master WHERE type='index' AND name=?`; if absent runs
   `CREATE INDEX IF NOT EXISTS <name> ON <table> (<columns>)` and logs
   `db migrate: added index <name> on <table>`. Detection is by **name
   only**; a same-named index with another definition is left alone.
3. **Unique ("constraint") indexes** — `EnsureConstraintIndexes`
   (`:628-663`): if the name exists, skip. Otherwise run the definition's
   `DuplicateProbe`; if it returns a row, log
   `db migrate: skipped unique index <name> due to existing duplicate value "<sample>"`
   and **continue without the index** (startup succeeds). Else run
   `CreateSQL` and log `db migrate: added unique index <name>`.
4. Re-secure file modes (`:493`).

Errors are wrapped as `migrate table <t>: ...`, `migrate indexes: ...`,
`migrate constraint indexes: ...` and abort startup
(`internal/store/db.go:484,488,491`; `log.Fatalf("init db: %v")`,
`internal/app/run.go:150-152`).

Quirks to reproduce (or consciously fix in both binaries):

- The plugin-table duplicate probes filter `trim(col) <> ''`
  (`internal/store/db.go:370-465`) but the indexes themselves do not, so
  duplicates on blank keys pass the probe and then make `CREATE UNIQUE
  INDEX` fail, which aborts startup.
- If a unique index was skipped, every `INSERT ... ON CONFLICT(<cols>) DO
  UPDATE` on that table fails at runtime ("ON CONFLICT clause does not match
  any PRIMARY KEY or UNIQUE constraint"): `plugin_states`
  (`internal/store/db_plugin_states.go:26-37`), `plugin_runtime_status`
  (`internal/store/db_plugin_records.go:363-395`), `plugin_resource_schemas`
  (`internal/store/db_plugin_resource_schemas.go:55-71`).
- Legacy upgrade covered by tests: a `sites` table without `quic` gains it
  with default 0 (`internal/app/rule_source_ip_test.go:90-132`).

### 2.3 Tables (19)

Each block below is the exact `CREATE TABLE IF NOT EXISTS` text Go issues on
a fresh database (`EnsureTable` joins `name + " " + definition` with `", "`
on one line, `internal/store/db.go:547-551`; wrapped here for reading).
On upgraded databases later columns were appended by `ALTER TABLE ... ADD
COLUMN` with the same definition text.

General rules:

- All tables except `web_session_revocations` use
  `id INTEGER PRIMARY KEY AUTOINCREMENT`, so `sqlite_sequence` exists and ids
  are never reused. That matters: rule/range/NAT ids become kernel owner ids
  (`internal/app/kernel_rule_id.go:23-25`, hot-restart `candidate_rules.owner_id`,
  `internal/app/kernel_runtime_hotrestart_linux.go:103-120`), logs/audit are
  trimmed and paged by id, and undo paths re-insert rows with their old ids
  (`internal/store/db_plugin_resource_schemas.go:147-159`,
  `internal/store/db_plugin_records.go:458-472`).
- Booleans are `INTEGER` 0/1, written via `boolToInt`
  (`internal/store/db.go:807-812`) and filtered as `enabled = 1`; readers
  treat any non-zero as true.
- No foreign keys anywhere; links (`managed_network_reservations.managed_network_id`,
  every `plugin_id`) are by convention.

**Forwarding configuration** (`internal/store/db.go:43-138`)

```sql
CREATE TABLE IF NOT EXISTS rules (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  in_interface TEXT NOT NULL DEFAULT '', in_ip TEXT NOT NULL DEFAULT '',
  in_port INTEGER NOT NULL DEFAULT 0, out_interface TEXT NOT NULL DEFAULT '',
  out_ip TEXT NOT NULL DEFAULT '', out_source_ip TEXT NOT NULL DEFAULT '',
  out_port INTEGER NOT NULL DEFAULT 0, protocol TEXT NOT NULL DEFAULT 'tcp',
  remark TEXT NOT NULL DEFAULT '', tag TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, transparent INTEGER NOT NULL DEFAULT 0,
  engine_preference TEXT NOT NULL DEFAULT 'auto')
CREATE TABLE IF NOT EXISTS sites (
  id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL DEFAULT '',
  listen_ip TEXT NOT NULL DEFAULT '0.0.0.0',
  listen_iface TEXT NOT NULL DEFAULT '', backend_ip TEXT NOT NULL DEFAULT '',
  backend_source_ip TEXT NOT NULL DEFAULT '',
  backend_http INTEGER NOT NULL DEFAULT 0,
  backend_https INTEGER NOT NULL DEFAULT 0, quic INTEGER NOT NULL DEFAULT 0,
  tag TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  transparent INTEGER NOT NULL DEFAULT 0)
CREATE TABLE IF NOT EXISTS ranges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  in_interface TEXT NOT NULL DEFAULT '', in_ip TEXT NOT NULL DEFAULT '',
  start_port INTEGER NOT NULL DEFAULT 0, end_port INTEGER NOT NULL DEFAULT 0,
  out_interface TEXT NOT NULL DEFAULT '', out_ip TEXT NOT NULL DEFAULT '',
  out_source_ip TEXT NOT NULL DEFAULT '',
  out_start_port INTEGER NOT NULL DEFAULT 0,
  protocol TEXT NOT NULL DEFAULT 'tcp', remark TEXT NOT NULL DEFAULT '',
  tag TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
  transparent INTEGER NOT NULL DEFAULT 0)
CREATE TABLE IF NOT EXISTS egress_nats (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  parent_interface TEXT NOT NULL DEFAULT '',
  child_interface TEXT NOT NULL DEFAULT '',
  out_interface TEXT NOT NULL DEFAULT '',
  out_source_ip TEXT NOT NULL DEFAULT '',
  protocol TEXT NOT NULL DEFAULT 'tcp+udp',
  nat_type TEXT NOT NULL DEFAULT 'symmetric',
  enabled INTEGER NOT NULL DEFAULT 1)
CREATE TABLE IF NOT EXISTS ipv6_assignments (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  parent_interface TEXT NOT NULL DEFAULT '',
  target_interface TEXT NOT NULL DEFAULT '',
  parent_prefix TEXT NOT NULL DEFAULT '',
  assigned_prefix TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '',
  prefix_len INTEGER NOT NULL DEFAULT 128, remark TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1)
CREATE TABLE IF NOT EXISTS managed_networks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL DEFAULT '',
  bridge_mode TEXT NOT NULL DEFAULT 'create',
  bridge TEXT NOT NULL DEFAULT '', bridge_mtu INTEGER NOT NULL DEFAULT 0,
  bridge_vlan_aware INTEGER NOT NULL DEFAULT 0,
  uplink_interface TEXT NOT NULL DEFAULT '',
  ipv4_enabled INTEGER NOT NULL DEFAULT 0,
  ipv4_cidr TEXT NOT NULL DEFAULT '', ipv4_gateway TEXT NOT NULL DEFAULT '',
  ipv4_pool_start TEXT NOT NULL DEFAULT '',
  ipv4_pool_end TEXT NOT NULL DEFAULT '',
  ipv4_dns_servers TEXT NOT NULL DEFAULT '',
  ipv6_enabled INTEGER NOT NULL DEFAULT 0,
  ipv6_parent_interface TEXT NOT NULL DEFAULT '',
  ipv6_parent_prefix TEXT NOT NULL DEFAULT '',
  ipv6_assignment_mode TEXT NOT NULL DEFAULT 'single_128',
  auto_egress_nat INTEGER NOT NULL DEFAULT 0,
  remark TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1)
CREATE TABLE IF NOT EXISTS managed_network_reservations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  managed_network_id INTEGER NOT NULL DEFAULT 0,
  mac_address TEXT NOT NULL DEFAULT '',
  ipv4_address TEXT NOT NULL DEFAULT '', remark TEXT NOT NULL DEFAULT '')
```

Notes:

- `rules.engine_preference` is normalized on read and write (`''`→`auto`,
  lower-cased; `internal/app/dataplane.go:525-536`, `internal/app/db.go:61,80`).
- `sites.backend_http`/`backend_https` are backend ports (0 = off).
- `egress_nats.protocol` is canonicalized on read and write to the
  `+`-joined subset of `tcp`,`udp`,`icmp` in that order (input separators
  `+ , / |` and whitespace; empty → `tcp+udp`); `nat_type` `''`→`symmetric`,
  else lower-cased (`internal/app/egress_nat.go:40-112`, `internal/app/db.go:196-222`).
- `ipv6_assignments`: legacy rows may hold only `address`+`prefix_len` or
  only `assigned_prefix`. On every read and write
  `hydrateIPv6AssignmentCompatibilityFields` derives the other pair
  (canonical CIDR, network address literal, mask bits) and trims strings
  (`internal/app/ipv6_assignment.go:81-111`, `internal/app/db.go:240-269`).
- `managed_networks` is normalized on read and write
  (`internal/app/api_managed_networks.go:27-69`, `internal/app/db.go:279-328`):
  trims strings; `bridge_mode` `''`→`create` (`existing` forces
  `bridge_mtu=0`, `bridge_vlan_aware=0`); `ipv6_assignment_mode` aliases
  `''|single|single_ip|single_128|ip_128` → single-/128 mode and
  `prefix|prefix64|prefix_64` → /64 mode (literals from `internal/managednet`;
  **UNSURE** of the /64 literal). `ipv4_dns_servers` is a free-form string.
  Deleting a network deletes its reservations first, in two statements with
  no transaction of their own (`internal/store/db_managed_networks.go:101-107`).

**Plugin data and runtime state** (`internal/store/db.go:139-265`)

```sql
CREATE TABLE IF NOT EXISTS plugin_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '', record_key TEXT NOT NULL DEFAULT '',
  data_json TEXT NOT NULL DEFAULT 'null', enabled INTEGER NOT NULL DEFAULT 1,
  revision INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_states (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1, updated_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_runtime_status (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL DEFAULT '',
  target_type TEXT NOT NULL DEFAULT '', target_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'idle', revision INTEGER NOT NULL DEFAULT 0,
  applied_revision INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_resource_schemas (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '',
  schema_version INTEGER NOT NULL DEFAULT 1,
  schema_digest TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  transaction_id TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_resource_migrations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  transaction_id TEXT NOT NULL DEFAULT '',
  plugin_id TEXT NOT NULL DEFAULT '', resource_id TEXT NOT NULL DEFAULT '',
  previous_schema_exists INTEGER NOT NULL DEFAULT 0,
  previous_schema_version INTEGER NOT NULL DEFAULT 0,
  previous_schema_digest TEXT NOT NULL DEFAULT '',
  records_json TEXT NOT NULL DEFAULT '[]',
  runtime_status_json TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_owned_resources (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL DEFAULT '',
  resource_type TEXT NOT NULL DEFAULT '',
  resource_key TEXT NOT NULL DEFAULT '',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_net_transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  transaction_id TEXT NOT NULL DEFAULT '',
  plugin_id TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '',
  state_json TEXT NOT NULL DEFAULT '{}',
  started_count INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_event_deliveries (
  id INTEGER PRIMARY KEY AUTOINCREMENT, delivery_id TEXT NOT NULL DEFAULT '',
  plugin_id TEXT NOT NULL DEFAULT '',
  subscription_id TEXT NOT NULL DEFAULT '', topic TEXT NOT NULL DEFAULT '',
  sequence INTEGER NOT NULL DEFAULT 0, published_at TEXT NOT NULL DEFAULT '',
  source_plugin TEXT NOT NULL DEFAULT '',
  target_plugin TEXT NOT NULL DEFAULT '',
  resource_id TEXT NOT NULL DEFAULT '',
  schema_version INTEGER NOT NULL DEFAULT 1,
  payload_json TEXT NOT NULL DEFAULT '{}',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 1,
  next_attempt_unix_ms INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending',
  last_error TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_operations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  operation_id TEXT NOT NULL DEFAULT '', plugin_id TEXT NOT NULL DEFAULT '',
  operation_key TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending', phase TEXT NOT NULL DEFAULT '',
  input_json TEXT NOT NULL DEFAULT 'null',
  state_json TEXT NOT NULL DEFAULT 'null',
  result_json TEXT NOT NULL DEFAULT 'null',
  error_json TEXT NOT NULL DEFAULT 'null',
  attempts INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 1,
  next_attempt_unix_ms INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')
```

Notes:

- `plugin_records`: insert sets `revision=1` and both timestamps to SQL-now;
  update bumps `revision` and `updated_at` (`internal/store/db_plugin_records.go:65-95`).
  Secret re-encryption rewrites `data_json` only, leaving `revision` and
  `updated_at` alone (`:97-110`). Reserved `resource_id`s: `__kv`, `__secret`
  (`internal/app/plugin_control_runtime.go:30-31`). Quota accounting per row
  is `len(plugin_id)+len(resource_id)+len(record_key)+len(data_json)+64`,
  shared with `plugin_operations` (+128 per row over its id/key/kind/phase
  and four JSON columns) (`internal/store/db_plugin_records.go:9,251-351`,
  `internal/store/db_plugin_operations.go:9`).
- `plugin_states`: upsert on `plugin_id` (`internal/store/db_plugin_states.go:26-37`);
  no row means "manifest default".
- `plugin_runtime_status.target_type` values: `resource`, `action`,
  `control`, `worker`, `event`, `timer`, `hook` (string literals across
  `internal/app`). Upsert inserts `revision=1`; on conflict
  `revision=revision+1` and `applied_revision` replaced only if the new one
  is > 0 (`internal/store/db_plugin_records.go:363-382`).
  `MarkPluginRuntimeError` does not bump `revision` (`:384-395`);
  `MarkPluginRuntimeApplied` sets `status='applied'` (`:397-415`).
- `plugin_resource_schemas.status` is `active`, or `pending` with
  `transaction_id` set. Anything not `active` with an empty
  `transaction_id`, or pending under another transaction, blocks writes to
  the resource (`internal/store/db_plugin_resource_schemas.go:82-94`).
- `plugin_resource_migrations` is the undo journal of a schema/reconcile
  pass; JSON formats in 2.7.
- `plugin_owned_resources` are leases on host network objects;
  `resource_type` ∈ `net.link`, `net.link.state`, `net.link.offload`,
  `net.addr`, `net.route`, `net.rule`, `net.neigh`, `net.tuntap`,
  `net.namespace` (`internal/app/plugin_resource_ownership.go:18-26`), and
  in Rust only `net.link.qdisc` (the root qdisc of `net.qdisc.replace`).
  `metadata_json` shapes are per type (e.g. `pluginOwnedNeighMutation`,
  `:113-122`) and carry a `boot_id` from `/proc/sys/kernel/random/boot_id`
  (`:124-135`).
- `plugin_net_transactions` is a write-ahead journal for host
  route/rule/neighbor batches; `kind` ∈ `route`, `rule`, `neighbor`;
  `transaction_id` is 32 lower-hex (`internal/app/plugin_control_net_journal.go:18-22,130-136`).
- `plugin_event_deliveries.status` ∈ `pending`, `dead`
  (`internal/store/db_plugin_event_deliveries.go:11-14`). Insert validation:
  `delivery_id` 32 hex, non-empty identity/topic/`published_at`,
  `sequence ≤ 2^63-1`, `schema_version ≥ 1`, `max_attempts ≥ 1`, valid JSON
  payload (`:327-347`); `last_error` truncated to 4096 bytes (`:256-259`);
  `published_at` is Go RFC3339Nano UTC (`internal/app/plugin_control_events.go:618,1083`).
- `plugin_operations` uses compare-and-swap on `revision`
  (`internal/store/db_plugin_operations.go:221-284`); `status` ∈ `pending`,
  `running`, `retry_wait`, `completed`, `failed`, `cancelled`;
  `operation_id` is 32 lower-hex (`internal/app/plugin_control_operations.go:111`).
  All four `*_json` columns are **always** secret envelopes (3.3); plaintext
  is rejected on read (`internal/app/plugin_control_operations.go:543-556`).

**Logs, audit and panel sessions** (`internal/store/db.go:208-226,266-272`)

```sql
CREATE TABLE IF NOT EXISTS plugin_audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL DEFAULT '',
  operation TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL DEFAULT 'system',
  outcome TEXT NOT NULL DEFAULT '', details_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS plugin_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, plugin_id TEXT NOT NULL DEFAULT '',
  level TEXT NOT NULL DEFAULT 'info', message TEXT NOT NULL DEFAULT '',
  fields_json TEXT NOT NULL DEFAULT '{}', event TEXT NOT NULL DEFAULT '',
  worker TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT '')
CREATE TABLE IF NOT EXISTS web_session_revocations (
  session_id TEXT PRIMARY KEY, expires_unix INTEGER NOT NULL DEFAULT 0)
```

Notes:

- `plugin_audit_logs`: the writer lower-cases and trims `plugin_id`,
  `operation`, `actor`, `outcome`; `details_json` over 16 KiB becomes
  `{"_truncated":true}` (`internal/app/api_plugin_audit.go:17,30-51`);
  `plugin_id` may be `''` (e.g. `secrets.rotate`,
  `internal/app/api_plugin_secrets.go:29-33`).
- `plugin_logs.created_at` comes from Go (RFC3339Nano UTC), not SQL
  (`internal/app/plugin_control_logs.go:157,179`, `internal/store/db_plugin_logs.go:30-32`).
- `web_session_revocations` is not a rowid alias (implicit
  `sqlite_autoindex_web_session_revocations_1`) and is written with
  `INSERT OR REPLACE` (`internal/app/web_auth.go:750`).

### 2.4 Plain indexes (31) — `internal/store/db.go:275-307`

| name | table (columns) |
|---|---|
| idx_rules_enabled | rules (enabled) |
| idx_rules_tag | rules (tag) |
| idx_rules_protocol | rules (protocol) |
| idx_rules_listener | rules (in_interface, in_ip, in_port, protocol, enabled) |
| idx_rules_target | rules (out_interface, out_ip, out_port, enabled) |
| idx_sites_enabled | sites (enabled) |
| idx_sites_domain | sites (domain) |
| idx_sites_listener | sites (listen_iface, listen_ip, enabled) |
| idx_ranges_enabled | ranges (enabled) |
| idx_ranges_tag | ranges (tag) |
| idx_ranges_protocol | ranges (protocol) |
| idx_ranges_listener | ranges (in_interface, in_ip, start_port, end_port, enabled) |
| idx_egress_nats_enabled | egress_nats (enabled) |
| idx_egress_nats_scope | egress_nats (parent_interface, child_interface, out_interface, enabled) |
| idx_managed_networks_enabled | managed_networks (enabled) |
| idx_managed_network_reservations_network_id | managed_network_reservations (managed_network_id) |
| idx_ipv6_assignments_enabled | ipv6_assignments (enabled) |
| idx_plugin_records_scope | plugin_records (plugin_id, resource_id) |
| idx_plugin_states_enabled | plugin_states (enabled) |
| idx_plugin_runtime_status_scope | plugin_runtime_status (plugin_id, target_type) |
| idx_plugin_resource_schemas_scope | plugin_resource_schemas (plugin_id, resource_id) |
| idx_plugin_resource_migrations_transaction | plugin_resource_migrations (transaction_id) |
| idx_plugin_owned_resources_plugin | plugin_owned_resources (plugin_id, resource_type) |
| idx_plugin_net_transactions_plugin | plugin_net_transactions (plugin_id, id) |
| idx_plugin_audit_logs_scope | plugin_audit_logs (plugin_id, id) |
| idx_plugin_logs_scope | plugin_logs (plugin_id, id) |
| idx_plugin_logs_level | plugin_logs (plugin_id, level, id) |
| idx_plugin_event_deliveries_due | plugin_event_deliveries (plugin_id, subscription_id, status, next_attempt_unix_ms, id) |
| idx_plugin_event_deliveries_source | plugin_event_deliveries (source_plugin, id) |
| idx_plugin_operations_state | plugin_operations (plugin_id, status, next_attempt_unix_ms, id) |
| idx_plugin_operations_kind | plugin_operations (plugin_id, kind, id) |

### 2.5 Unique indexes (14) — `internal/store/db.go:309-467`

Exact `CreateSQL` (all `CREATE UNIQUE INDEX IF NOT EXISTS`):

| name | definition |
|---|---|
| ux_sites_http_domain_enabled | `ON sites((CASE WHEN enabled = 1 AND backend_http > 0 AND trim(domain) <> '' THEN lower(trim(domain)) END))` |
| ux_sites_https_domain_enabled | `ON sites((CASE WHEN enabled = 1 AND backend_https > 0 AND trim(domain) <> '' THEN lower(trim(domain)) END))` |
| ux_managed_network_reservations_network_mac | `ON managed_network_reservations(managed_network_id, (CASE WHEN trim(mac_address) <> '' THEN lower(trim(mac_address)) END)) WHERE managed_network_id > 0 AND trim(mac_address) <> ''` |
| ux_managed_network_reservations_network_ipv4 | `ON managed_network_reservations(managed_network_id, (CASE WHEN trim(ipv4_address) <> '' THEN trim(ipv4_address) END)) WHERE managed_network_id > 0 AND trim(ipv4_address) <> ''` |
| ux_plugin_records_key | `ON plugin_records(plugin_id, resource_id, record_key)` |
| ux_plugin_states_plugin | `ON plugin_states(plugin_id)` |
| ux_plugin_runtime_status_target | `ON plugin_runtime_status(plugin_id, target_type, target_id)` |
| ux_plugin_resource_schemas_scope | `ON plugin_resource_schemas(plugin_id, resource_id)` |
| ux_plugin_resource_migrations_scope | `ON plugin_resource_migrations(plugin_id, resource_id)` |
| ux_plugin_owned_resources_key | `ON plugin_owned_resources(resource_type, resource_key)` |
| ux_plugin_net_transactions_id | `ON plugin_net_transactions(transaction_id)` |
| ux_plugin_event_deliveries_id | `ON plugin_event_deliveries(delivery_id)` |
| ux_plugin_operations_id | `ON plugin_operations(operation_id)` |
| ux_plugin_operations_key | `ON plugin_operations(plugin_id, operation_key)` |

The index **names** are an API contract: `SQLiteUniqueConstraintIndexName`
extracts the name from the error text `... index '<name>'` when the code is
`SQLITE_CONSTRAINT_UNIQUE` (`internal/store/db.go:681-699`), and the API maps
the four expression indexes to field-level validation issues
(`internal/app/api.go:3118-3128`, `internal/app/api_managed_network_reservations.go:284-300`).
SQLite only names the index in that message for indexes with expression
columns; for column-only indexes it lists `table.column`. So the
`ux_plugin_records_key` checks at `internal/app/api_plugin_data.go:523` and
`internal/app/plugin_control_runtime.go:5876` probably never match (**UNSURE**,
no test covers them). The Rust side must keep the message-parsing behaviour
for the four expression indexes.

### 2.6 Value encodings

- Timestamps written by SQL: `strftime('%Y-%m-%dT%H:%M:%fZ','now')`
  (`pluginNowSQL`, `internal/store/db_plugin_records.go:48`) → always
  millisecond precision, e.g. `2026-11-25T10:20:30.123Z`. Used for
  `created_at`/`updated_at` of plugin_records, plugin_states,
  plugin_runtime_status, plugin_resource_schemas, plugin_resource_migrations,
  plugin_owned_resources, plugin_net_transactions, plugin_audit_logs,
  plugin_event_deliveries, plugin_operations.
- Timestamps written by Go: `time.Now().UTC().Format(time.RFC3339Nano)`
  (variable fractional digits, trailing zeros trimmed, may have none):
  plugin_logs.created_at, plugin_event_deliveries.published_at, and every
  JSON file in sections 3–5. Some code sorts these strings lexically
  (e.g. history `CreatedAt`, `internal/app/plugin_package_apply.go:681`;
  binary `InstalledAt`, `internal/app/plugin_process_binaries.go:247`), so the
  format must match exactly.
- `next_attempt_unix_ms`: Unix milliseconds; `expires_unix`: Unix seconds.
- Normalize-on-read means old rows with non-canonical values are legal and
  must still parse (sections 2.3 notes).

### 2.7 JSON stored inside the database

| column | content | contract |
|---|---|---|
| plugin_records.data_json | plugin JSON; secret fields replaced by envelopes | section 3.3 |
| plugin_operations.{input,state,result,error}_json | envelope only | section 3.3 |
| plugin_resource_migrations.records_json | `json.Marshal([]store.PluginRecord)` | **untagged Go struct → PascalCase keys** `ID, PluginID, ResourceID, RecordKey, DataJSON, Enabled, Revision, CreatedAt, UpdatedAt` (`internal/store/types.go:106-116`, `internal/app/plugin_resource_migration.go:409`) |
| plugin_resource_migrations.runtime_status_json | `json.Marshal(*store.PluginRuntimeStatus)` or `null` | PascalCase `ID, PluginID, TargetType, TargetID, Status, Revision, AppliedRevision, LastError, UpdatedAt` (`internal/store/types.go:136-146`, `internal/app/plugin_resource_migration.go:439`); `''` (no backup) is also legal (`:573`) |
| plugin_net_transactions.state_json | `{"version":2,"boot_id":"...","entries":[...]}` | decoded **strictly** (`DisallowUnknownFields`, no trailing data), versions 1 and 2 accepted, 1..`pluginControlNetBatchMaxOperations` entries, ≤ 2 MiB (`internal/app/plugin_control_net_journal.go:18-58,103-128,376-408`) |
| plugin_owned_resources.metadata_json | per-type lease metadata | `internal/app/plugin_resource_ownership.go` (route/rule/neigh mutation structs) |
| plugin_audit_logs.details_json, plugin_logs.fields_json | sanitized maps | informational |
| plugin_event_deliveries.payload_json | event payload | must be valid JSON |

Go's `json.Unmarshal` matches field names case-insensitively, so a Rust
writer may emit other casing for `records_json` and still be read by Go, but
the Rust reader must accept the PascalCase Go writes.

### 2.8 Startup order of data recovery (all before the API listens)

1. `recoverPendingPluginStateRestore("forward.db", cfg.PluginsDir)` — file
   swap, **before** the DB is opened (`internal/app/run.go:137-146`).
2. `initDB("forward.db")` — schema reconcile (`internal/app/run.go:149`).
3. `newProcessManager` (`internal/app/procmgr.go:569`):
   1. IPC listener (`.forward-run/`);
   2. if `plugins.veer-state` exists: package manager recovery — trust
      rotations, batch transactions, single transactions, probation groups,
      expired stages, then probation boot accounting
      (`internal/app/plugin_package_trust.go:86-122`, `internal/app/procmgr.go:578`);
   3. roll back **every** pending `plugin_resource_migrations` transaction,
      in sorted transaction-id order (`internal/app/plugin_resource_migration.go:608-634`,
      `internal/app/procmgr.go:583`);
   4. recover pending `plugin_net_transactions` (restore host state;
      failures are logged and the rows kept as fences, `internal/app/procmgr.go:588-592`);
   5. plugin control runtime: open/create the secret keyring
      (`internal/app/plugin_control_runtime.go:400`) — only when
      `plugins_enabled` is true (`:394-396`);
   6. `migratePluginSecrets` — re-encrypt every non-active-key envelope and
      encrypt any plaintext `secret_fields`, then finalize a transitional
      keyring (`internal/app/procmgr.go:641-660`, `internal/app/plugin_secrets.go:569-649`);
   7. userspace worker handoff (`internal/app/procmgr.go:662`).

### 2.9 Forward compatibility (Rust writes, Go reads after rollback)

What the Go binary tolerates and what breaks it:

- Tolerated: extra tables, extra columns **with defaults**, extra indexes,
  extra rows in unknown `target_type`s/`status`es only where Go code does not
  switch on them. Go never drops, renames or retypes anything.
- Breaks Go INSERTs: any new `NOT NULL` column without a `DEFAULT` (Go
  inserts list only its own columns, e.g. `internal/store/db_rules.go:16-26`).
- Breaks Go upserts: missing `ux_*` indexes on `plugin_states`,
  `plugin_runtime_status`, `plugin_resource_schemas` (Go would recreate them
  at its next start unless duplicates exist; with blank-key duplicates the
  create fails and Go refuses to start).
- Renaming a table: Go would `CREATE TABLE IF NOT EXISTS` an empty one and
  lose the data from its view.
- Changing `id` from `AUTOINCREMENT`, or deleting `sqlite_sequence` rows,
  allows id reuse that Go does not expect (kernel owner ids, paging).
- Strictly decoded JSON (Go fails on unknown fields or trailing data):
  `plugin_net_transactions.state_json`, the secret envelope object, the
  keyring file, the blob header, every `readPluginPackageJSON` file
  (`internal/app/plugin_package_trust.go:692-713`), repository JSON
  (`internal/app/plugin_repository.go:922-935`), the restore journal and the
  backup manifest. A Rust writer must not add fields to any of these.
  Note that `cleanupExpiredStages` deletes any staging directory whose
  `stage.json` fails to decode (`internal/app/plugin_package_stage.go:575-593`).
- Leniently decoded (unknown fields ignored): kernel hot-restart/runtime
  metadata, plugin map handoff, plugin process handoff, userspace worker
  handoff, binary store `selected.json`/`manifest.json`.
- Probation boot accounting (section 4.8): a binary that never sets
  `clean_shutdown` makes the other count unclean starts and, after 3, roll
  the plugin back automatically.

---

## 3. Secrets and key material

### 3.1 `forward.db.veer-secrets.key` (plugin secret keyring)

- Path: absolute DB path + `.veer-secrets.key`
  (`internal/app/plugin_secrets.go:28,87`). In-memory databases get an
  ephemeral random key instead (`:78-86`).
- Created on first use if missing (`loadOrCreatePluginSecretKeyring`,
  `internal/app/plugin_secrets.go:134-209`); parent dir `MkdirAll 0700`.
- Format: JSON, `json.MarshalIndent(..., "", "  ")`, **no trailing newline**
  (`:215`):

  ```json
  {
    "version": 1,
    "active_key": "<32 lower-hex>",
    "keys": { "<32 lower-hex>": "<std base64 of 32 bytes>" },
    "updated_at": "<RFC3339Nano UTC>"
  }
  ```

  Struct `pluginSecretKeyringFile` (`:35-40`). Key id =
  `hex(sha256(key)[:16])` (`:269-272`). Validation (`:253-267`):
  `version == 1`, `len(active_key) == 32`, 1–8 keys, active key present,
  each key decodes to 32 bytes and hashes to its id.
- Reading is strict: regular file (not symlink, opened through `os.Root`,
  same-file check), 1 byte–64 KiB, `chmod 0600` on every open,
  `DisallowUnknownFields`, no trailing JSON (`:168-208`).
- Writing: temp file `.veer-secrets-*` in the same dir, `chmod 0600`, write,
  `fsync`, rename over (`:211-251`). No directory fsync.
- A process-wide mutex `pluginSecretKeyFileMu` serializes keyring file
  access (`:67`); there is no cross-process lock.

### 3.2 Envelope and cipher

- Cipher: AES-256-GCM, Go `cipher.NewGCM` (12-byte random nonce, 16-byte tag
  appended to the ciphertext) (`internal/app/plugin_secrets.go:274-299`).
- AAD: `"veer-plugin-secret-v1\x00" + pluginID + "\x00" + resourceID + "\x00" + recordKey + "\x00" + path`
  (`:30,376-378`).
- Envelope (replaces the JSON value in place; `json.Marshal` field order):

  ```json
  {"$veer_secret":{"v":1,"kid":"<32 hex>","nonce":"<std b64>","ciphertext":"<std b64>"}}
  ```

  (`:42-51,295-298`). Detection: a JSON object that has a `$veer_secret`
  key (`:350-357`); once detected it is decoded strictly (only that key,
  only `v,kid,nonce,ciphertext`, no trailing data, `kid` 32 hex, non-empty
  nonce/ciphertext) (`:358-373`). Decrypt checks nonce length, tag length,
  and that the plaintext is valid JSON (`:301-348`).

### 3.3 What is encrypted, and the `path` of each value

| data | resourceID | recordKey | path | code |
|---|---|---|---|---|
| plugin secrets API (`secret.set`): whole `data_json` | `__secret` | secret name | `$` | `internal/app/plugin_secrets.go:387-390`, `internal/app/plugin_control_runtime.go:4250-4269` |
| resource fields listed in `secret_fields` (case-insensitive name match at any depth) | resource id | record key | see below | `internal/app/plugin_secrets.go:391-406`, `internal/app/plugin_secret_fields.go:69-81` |
| plugin operation payloads | `$operations` | operation_id | `input` / `state` / `result` / `error` | `internal/app/plugin_control_operations.go:25,494-528` |

Secret field path encoding (`pluginSecretValuePath`,
`internal/app/plugin_secret_fields.go:11-17`):

- top-level field: the key exactly as written in the JSON (`password`);
- nested: `"$" + json.Marshal([]string{...})`, array indices as decimal
  strings, e.g. `$["creds","0","password"]`. Go's `json.Marshal` escapes
  `<`, `>`, `&`, U+2028, U+2029 as `<` etc.; the Rust AAD builder must
  reproduce that or decryption of such keys fails.

When a record with `secret_fields` changes, Go re-marshals the object via
`map[string]json.RawMessage` (`internal/app/plugin_secret_fields.go:30-46`),
which sorts keys and compacts values; this is not a read contract but means
stored `data_json` text is Go-normalized.

Operation payloads are normalized before encryption (decode with
`UseNumber`, re-marshal, ≤ 256 KiB; envelope ≤ ~350 KiB)
(`internal/app/plugin_control_operations.go:18-25,502-528`).

### 3.4 Migration and rotation

- Startup migration (`internal/app/plugin_secrets.go:569-649`), one DB
  transaction: every `__secret` record, every `secret_fields` record of every
  non-builtin plugin in the catalog, envelopes discovered anywhere else in
  `plugin_records`, and all `plugin_operations` are re-encrypted to the
  active key (plaintext secret fields get encrypted). Envelopes it cannot
  decrypt in "discovered" records are left as they are (`:782-802`). Then a
  transitional keyring (more than one key) is rewritten to the active key only
  (`:880-906`).
- Per-plugin migration when a plugin registers (`internal/app/plugin_control_runtime.go:583`,
  `internal/app/plugin_secrets.go:651-691`).
- Rotation (`POST` secrets API, `internal/app/api_plugin_secrets.go:24-35`;
  `internal/app/plugin_secrets.go:821-878`): refused while any
  `plugin_resource_migrations` row exists; writes keyring {old keys + new,
  active=new}, re-encrypts in one transaction, then writes keyring {new}. A
  crash in between is finished by the next startup migration.

### 3.5 Panel session key `auth/session.key`

- Path `./auth/session.key` relative to the working directory
  (`internal/app/api.go:140`, `internal/app/web_auth.go:47-49,169-171`).
- Content: exactly 32 raw random bytes (not hex/base64); any other length is
  a startup error that tells the operator to delete it (`:236-238`).
- Create: `MkdirAll auth 0700` (+chmod), temp `.session.key-*` 0600, write,
  fsync, then `os.Link(temp, path)` so the first creator wins and everyone
  re-reads the winner (`:177-216`). Existing file with group/other bits gets
  `chmod 0600` (`:227-231`).
- Use (needed so cookies survive a Go↔Rust switch): HMAC-SHA256 over parts
  each followed by `0x00` (`:242-249`). Cookie `veer_session` =
  `b64url(ticketJSON) + "." + b64url(HMAC("veer-session", body))`
  (RawURLEncoding, `:251-255`); ticket JSON
  `{"v":1,"sid":...,"realm":...,"user":...(omitempty),"iat":...,"seen":...,"fp":...}`
  (`:72-80`); `sid` = b64url(16 random bytes) (`:311-318`); CSRF =
  b64url(HMAC("csrf", sid)[:18]); fingerprints = b64url(HMAC("token", web_token)[:16])
  and b64url(HMAC("system", user, hash)[:16]) (`:281-295`).
- Revocations: table `web_session_revocations`, `expires_unix` = `iat` +
  session lifetime (`:352-354`, `:743-752`).

### 3.6 Panel TLS material `tls/`

- Only used when `web_tls` is on and no `web_tls_cert_file` is configured
  (`internal/app/api_tls.go:84-110`). Paths `./tls/panel.crt`,
  `./tls/panel.key` (`:32-34,77-80`).
- Kept across restarts; regenerated only if unreadable, outside validity, or
  via `veer tls regenerate` (`:119-138`, `internal/app/tls_cli.go:138-160`).
- Generation (`internal/app/api_tls.go:247-282`): ECDSA P-256 (Rust since
  2026-12: P-384 with SHA-384; existing P-256 pairs are kept); serial random
  < 2^128; subject `CN="Veer panel"` (+ `" " + second DNS name`), `O=Veer`;
  NotBefore = now−1h, NotAfter = now+10y; KeyUsage DigitalSignature,
  ExtKeyUsage ServerAuth; SANs: `localhost`, hostname, 127.0.0.1, ::1, the
  bind address, all non-link-local interface addresses (`:198-245`).
- Encoding: cert PEM `CERTIFICATE`; key PEM `EC PRIVATE KEY` (SEC1,
  `x509.MarshalECPrivateKey`). Dir `0700`; key written first, mode 0600;
  cert mode 0644 (explicit chmod, not affected by umask); each via temp
  `.<name>.tmp-*` + fsync + rename (`:140-189`).
- Fingerprint shown/pinned by clients: uppercase colon-separated SHA-256 of
  the DER (`:286-296`).
- Configured cert/key files are only read, and reloaded when they change
  (≥ 30 s gap) (`:37,334-370`).

---

## 4. Plugin state on disk

### 4.1 Plugins directory

- `plugins_dir` from config, default `plugins` (`internal/app/plugin_runtime.go:18`,
  `internal/app/config.go:365-371`), relative to the working directory.
- One subdirectory per installed plugin, `plugins/<plugin_id>/plugin.json`
  (`internal/app/plugin_runtime.go:19`). The package manager, blob store and
  binary store refuse a `plugins_dir` that is itself a symlink and create it
  0700 (`internal/app/plugin_package_trust.go:48-65`).

### 4.2 `plugins.veer-state/` layout

State root = realpath(`plugins_dir`) + `.veer-state`
(`internal/app/plugin_package_trust.go:67`). Subdirectories created 0700 by
the package manager (`:68-84`) and the blob/binary stores:

```
plugins.veer-state/
  staging/<stageID>/               upload, package.tar.gz, extracted/<pluginID>/, stage.json
  transactions/<txID>/             transaction.json, candidate/, backup/, failed-candidate/, recovered-candidate/
  history/<pluginID>/<historyID>/  history.json, plugin/
  batches/<batchID>/               batch.json, candidates/<pluginID>/, backups/<pluginID>/, failed/<pluginID>/
  trust/<keyID>.json               PluginTrustKey
  trust-rotations/<id>.json        pluginTrustRotationJournal
  probation/<pluginID>.json        PluginPackageProbation
  probation-groups/<groupID>.json  PluginPackageProbationGroup
  repositories/<repoID>/           root.json, repository.json, catalog.json, versions.json, metadata/, targets/
  repository-policies/<pluginID>.json  PluginRepositoryPolicy
  provenance/<pluginID>.json       PluginPackageProvenance
  blobs/<pluginID>/<key>.blob      blob store (4.10)
  blob-uploads/<pluginID>/upload_<hex>.upload
  cores/<owner>/<id>/<goos>-<goarch>/{selected.json,<version>/manifest.json,...}  binary store (4.11)
  cores/.staging/<pid>-*/
```

All ids (`stageID`, `txID`, `batchID`, operation ids, restore ids) are
`hex(16 random bytes)` (`internal/app/plugin_package_trust.go:630-636`).
`historyID` = `UTC(created).Format("20060102T150405.000000000Z") + "-" + txID[:8]`
(`internal/app/plugin_package_apply.go:632-634`).

### 4.3 Atomic JSON writer and strict reader

- `writePluginPackageJSONAtomic(path, v, replace)` (`internal/app/plugin_package_trust.go:638-690`):
  `MarshalIndent` 2 spaces **plus trailing `\n`**, `MkdirAll 0700`, temp
  `<path>.tmp-<32hex>` `O_EXCL` 0600, write, fsync, close; if `!replace` and
  target exists → error; rename (on failure with replace: remove target and
  retry); final `chmod 0600`. No directory fsync.
- `writePluginPackageFileAtomic` for raw bytes (repository `root.json`,
  `internal/app/plugin_repository.go:959`).
- `readPluginPackageJSON` (`internal/app/plugin_package_trust.go:692-713`):
  regular non-symlink file ≤ 1 MiB, `DisallowUnknownFields`, no trailing
  values.
- Deletion goes through `removePluginPackageManagedPath(root, target)`
  which refuses targets outside the root (`internal/app/plugin_package_archive.go:268`).

### 4.4 Staging (`staging/<stageID>/`)

- Created per upload (`internal/app/plugin_package_stage.go:25-49`): raw
  upload in `upload`, extracted container archive `package.tar.gz`
  (`internal/app/plugin_package_container.go:19`), tree in
  `extracted/<pluginID>/`, metadata `stage.json` written with `replace=false`
  (`internal/app/plugin_package_stage.go:155`).
- `stage.json` = `{"stage": PluginPackageStage, "signature": "..."}`
  (`internal/app/plugin_package_stage.go:16-19`; `PluginPackageStage` fields
  `internal/app/plugin_package_types.go:40-81`).
- Lifetime 24 h (`internal/app/plugin_package_types.go:11`); expired or
  undecodable stages are deleted by `cleanupExpiredStages` every time a
  package manager is constructed (startup recovery and **every** package /
  repository API request, `internal/app/api_plugin_packages.go:30` etc.).

### 4.5 Install/update/uninstall transactions (`transactions/<txID>/`)

- `transaction.json` = `pluginPackageTransaction`
  (`internal/app/plugin_package_types.go:229-249`). It stores **absolute
  paths** (`target_dir`, `candidate_dir`, `backup_dir`, `stage_dir`) that are
  validated against `pluginsRoot`/`stateRoot` on recovery
  (`internal/app/plugin_package_apply.go:399-452`); moving the install
  directory invalidates pending transactions.
- `resource_migration_id` = txID ties the file transaction to the DB
  resource-migration journal.
- Phases: `prepared` → `old_moved` → `new_moved` → `runtime_prepared` →
  `runtime_applied` (`internal/app/plugin_package_apply.go:124-284`).
- Recovery (`internal/app/plugin_package_apply.go:454-544`): phases
  `runtime_prepared`/`runtime_applied` roll forward (commit DB migration,
  apply provenance, uninstall cleanup of owned resources, finalize history,
  purge blobs and `store.DeletePluginData` when `purge_data`); every earlier
  phase rolls back (rollback DB migration, move `backup/` back, set aside a
  half-installed target as `recovered-candidate`, restore provenance,
  re-apply runtime) and the tx dir is removed.

### 4.6 History (`history/<pluginID>/<historyID>/`)

- `history.json` = `PluginPackageHistoryEntry`
  (`internal/app/plugin_package_types.go:179-190`) written with
  `replace=false`, then `backup/` renamed to `plugin/`
  (`internal/app/plugin_package_apply.go:546-613`).
- Newest 10 kept per plugin (`pluginPackageHistoryLimit`,
  `internal/app/plugin_package_types.go:12`; prune `internal/app/plugin_package_apply.go:685-699`),
  ordered by the `created_at` string.

### 4.7 Batches (`batches/<batchID>/`)

- `batch.json` = `pluginPackageBatchTransaction` (`internal/app/plugin_package_types.go:103-131`),
  candidates and backups per plugin (`internal/app/plugin_package_batch.go:198-280`),
  `failed/<pluginID>` on rollback (`:421,487`). Recovered at startup by
  `recoverBatchTransactions` (`:729-790`).

### 4.8 Probation (`probation/`, `probation-groups/`)

- `probation/<pluginID>.json` = `PluginPackageProbation`
  (`internal/app/plugin_package_types.go:144-160`), groups
  `PluginPackageProbationGroup` (`:162-177`).
- Window 10 min, 3 restarts, 3 boots (`internal/app/plugin_package_types.go:21-23`).
- Boot accounting across binaries (`internal/app/plugin_package_probation.go:207-271`):
  `stopAll` sets `clean_shutdown=true` (`internal/app/procmgr.go:4852-4854`);
  at startup a record with `clean_shutdown=true` is reset to false, one
  without it gets `unclean_starts++`; at 3 the plugin is rolled back to
  `previous_history_id`. Expired windows are completed (file removed).
- Checked periodically from the monitor loop (`internal/app/procmgr.go:5457`).

### 4.9 Trust, provenance, repositories, policies

- `trust/<keyID>.json` = `PluginTrustKey` (`internal/app/plugin_package_types.go:203-212`),
  keyID = `hex(sha256(ed25519 pubkey)[:16])` (`internal/app/plugin_package_trust.go:625-628`,
  `:183,250`). File name must equal the id (`:221`).
- `trust-rotations/<id>.json` = `pluginTrustRotationJournal`
  (`internal/app/plugin_package_trust_rotation.go:15-22,46`), recovered first
  at manager construction (`:53`).
- `provenance/<pluginID>.json` = `PluginPackageProvenance`
  (`internal/app/plugin_repository_types.go:128-139`, `internal/app/plugin_package_provenance.go:91,108`).
- `repositories/<id>/`: `root.json` (raw TUF root, 0600), `repository.json`
  (`PluginRepository`, `internal/app/plugin_repository_types.go:26-43`),
  `catalog.json` (`PluginRepositoryCatalog`, `:62-70`), `versions.json`
  (`pluginRepositoryVersionLedger`, `:116-126`), and TUF caches `metadata/`,
  `targets/` (`internal/app/plugin_repository.go:73-96,182,386,399-412,678,895-897`).
- `repository-policies/<pluginID>.json` = `PluginRepositoryPolicy`
  (`internal/app/plugin_repository_policy.go:24-33,201`).

### 4.10 Blob store (`blobs/`, `blob-uploads/`)

- File `blobs/<pluginID>/<key>.blob` (`internal/app/plugin_blob_store.go:21-34,246-250`):
  - bytes 0–7: magic `VEERBLB1`;
  - bytes 8–11: big-endian uint32 header length L (2 ≤ L ≤ 4084);
  - bytes 12–12+L: compact JSON `{"format_version":1,"key":...,"bytes":...,"sha256":"<64 lower hex>","created_at":"RFC3339Nano","updated_at":"RFC3339Nano"}`;
  - zero padding to 4096; payload from offset 4096.
  (`:36-43,713-726`).
- Validation on open (`:728-783`): regular non-symlink, size ≥ 4096,
  strict header JSON, `format_version==1`, `key` equals the file name key,
  `updated_at ≥ created_at`, file size == 4096 + `bytes`. `Verify`
  re-hashes the payload (`:482-507`).
- Upload: `blob-uploads/<pluginID>/upload_<32hex>.upload` starts with a
  4096-byte zero header; commit writes the header, fsyncs, renames over the
  target and fsyncs the directory (`:143-191,232-309`). `created_at` of a
  replaced blob is preserved.
- `blob-uploads/` is deleted wholesale at every store construction
  (`:127-132`).
- Quotas from config: 1024 objects/plugin, 64 MiB/object, 256 MiB/plugin,
  2 GiB global (`internal/app/plugin_resource_limits.go:29-32`).

### 4.11 Plugin binary store (`cores/`)

- `cores/<owner>/<id>/<GOOS>-<GOARCH>/` (`internal/app/plugin_process_binaries.go:198-221`),
  ≤ 8 ids per owner, ≤ 4 versions, ≤ 1 GiB per owner (`:28-33,680-705`).
- `selected.json` = `{"version":"...","previous":"..."}`; `<version>/manifest.json`
  = `pluginBinaryInfo` with absolute `path` (`:52-66`). Written compact via
  temp `.metadata-*` + rename + dir fsync (`:336-357`); read leniently,
  ≤ 8 KiB (`:275-300`).
- `cores/.staging/` and the process private dirs are reclaimed at start
  (`:127-135`, `internal/app/plugin_control_process_linux.go:21-30`).

### 4.12 State backup (`veer plugin backup`)

- CLI only, runs against a **live** daemon (`internal/app/plugin_state_backup.go:58-165`).
- Snapshot: `VACUUM INTO '<tmp>/database-<n>.db'` on a handle opened with
  `initDB` (`:196-207`), copy of the keyring if present, walk of
  `plugins/` and `plugins.veer-state/` skipping `blob-uploads/` and
  `cores/.staging/` (`:285-348`). Fingerprint of the trees + keyring before
  and after; up to 3 attempts if anything changed (`:110-162`).
- Archive (`:368-436`): `.tar.gz`, first entry `backup.json`, then entries
  sorted by name; every entry `TypeReg`, mode 0600, uid/gid 0, mtime 0;
  gzip header mtime 0, OS 255. Names: `database/forward.db`,
  `database/forward.db.veer-secrets.key`, `plugins/...`, `state/...`.
- `backup.json` = `{"format_version":1,"created_at":...,"runtime_version":"1.0.0","files":[{"path","sha256","bytes"}]}`
  (`:29-41`, `internal/app/plugin_runtime.go:45`), MarshalIndent + `\n`.
- Limits: 32768 entries, 2 GiB/file, 16 GiB total (`internal/app/plugin_state_backup.go:21-27`).

### 4.13 State restore (`veer plugin restore`, applied at next start)

- Stage (CLI, `internal/app/plugin_state_restore.go:232-299`): refuses if
  `forward.db.veer-restore.json` exists; copies the archive to
  `<dbdir>/.veer-restore-<id>/backup.tar.gz`, extracts to `payload/`,
  validates (strict manifest, `backup.json` first entry, only listed regular
  entries, sizes and SHA-256 match, `quick_check`, tables `rules`,
  `plugin_records`, `plugin_states` present, keyring decodes, every envelope
  and operation decrypts; `:734-986`), writes the journal with `replace=false`.
- Journal `pluginStateRestoreJournal` (`:44-69`): fixed four items in order
  `plugins` (dir → pluginsRoot), `state` (dir → pluginsRoot.veer-state),
  `secret_key` (file, `desired` = archive has a keyring), `database` (file
  → forward.db). Candidate/backup names
  `<parent>/.veer-restore-<id>-<name>-candidate|-backup` (`:301-328`).
  All paths absolute and re-derived/compared on load (`:665-707`).
- Apply at daemon start before `initDB` (`internal/app/run.go:137`,
  `internal/app/plugin_state_restore.go:330-406`): re-verify the staged
  archive digest and re-extract; phase `applying`; per item
  `pending→prepared→backing_up→backed_up→installing→installed`, journal
  rewritten after each step (`:474-567`); validate; phase `applied`;
  cleanup removes candidates, backups, stage root and the journal (`:620-632`).
  On error: rename backups back in reverse order, phase `failed`, keep the
  journal (`:569-618`); startup then reports it and continues.
- Only `forward.db` itself is swapped; existing `forward.db-wal`/`-shm` are
  not touched (**UNSURE** whether a WAL left by an unclean stop could be
  replayed onto the restored file; the daemon is expected to have stopped
  cleanly).

---

## 5. Other files the daemon persists

### 5.1 Kernel state

- Metadata root (`kernelMetadataStateRoot`, `internal/app/kernel_runtime_hotrestart_linux.go:517-528`):
  `VEER_RUNTIME_STATE_DIR` / `FORWARD_RUNTIME_STATE_DIR`, else
  `dirname(VEER_HOT_RESTART_MARKER)/.kernel-state`, else
  `dirname(executable)/.kernel-state`, else `$TMPDIR/forward-kernel-state`.
  deploy.sh sets it to `<install>/.kernel-state` (`deploy.sh:132,484`).
- Files (compact JSON, `os.WriteFile 0644` → 0600 under umask, not atomic):
  - `hot-restart/<engine>/meta.json` and `runtime/<engine>/meta.json`
    (`tc`, `xdp`) = `kernelHotRestartMetadata` (`:89-101`, writes `:584-614`);
  - `hot-restart/plugin-maps/meta.json` (`internal/app/plugin_map_handoff_linux.go:38,183-198`);
  - `plugin-processes/handoff.json` = `pluginProcessHandoffState` (temp
    `.handoff-*` + fsync + rename, dir 0700; `internal/app/plugin_process_handoff_linux.go:36-70,162-200`).
- bpffs root `VEER_BPF_STATE_DIR` / `FORWARD_BPF_STATE_DIR`, default
  `/sys/fs/bpf/forward` (`internal/app/kernel_runtime_hotrestart_linux.go:509-515`):
  `hot-restart/<engine>/<map>` and `hot-restart/<engine>/programs/<prog>`
  pins (`:530-549`).
- These are hot-restart handoff contracts; detail belongs with the
  hot-restart inventory. Readers are lenient JSON (`:615-626`).

### 5.2 Hot-restart markers

`<install>/.hot-restart-kernel` and `.hot-restart-kernel.skip-stats`
(created and removed by deploy.sh, `deploy.sh:133-134,1983-2017`; read via
`VEER_HOT_RESTART_MARKER`, `internal/app/kernel_runtime_hotrestart_linux.go:24,387-389,492-507`).

### 5.3 IPC run directory

- `<exe dir>/.forward-run/` 0700, socket `forward-ctl.sock`
  (`internal/ipcsec/ipc_security_linux.go:16-29`).
- `.forward-run/userspace-workers.json` = `{"format_version":1,"owner_pid":N,"created_at":"<time>","workers":[{"kind","index","pid","start_ticks","binary_hash"}]}`
  (`internal/app/userspace_hotrestart.go:12-44`), temp `.userspace-workers-*`
  0600 + fsync + rename (`internal/app/userspace_hotrestart_linux.go:74-106`).

### 5.4 Kernel module

- `/run/veer-kfuncs/` (0700): `init.lock` (exclusive flock during startup),
  `lock` (shared flock lease for the daemon's lifetime), `owner.json`
  (`kernelModuleIdentity`, 0600) (`internal/app/kernel_module_linux.go:178,215-241,303-315`).
- Installed module `<install>/kernel/<release>/<module>.ko` (temp + rename;
  `internal/app/kernel_module_install.go:18-20,64-66,284-300`).

### 5.5 Executables and process scratch

- Native plugin worker: executed from a memfd; if that fails, written to the
  first usable of `<exe dir>/.veer-plugin-worker/`, `/var/lib/veer/plugin-worker`,
  `$TMPDIR/veer-plugin-worker`, as `veer-plugin-worker-<hex(sha256[:8])>`
  (0700, `<path>.tmp` + rename) (`internal/app/plugin_native_worker_embed.go:40-98`).
- Plugin managed process private dirs `$TMPDIR/veer-plugin-processes-<euid>/<pid>-*/config`
  (0600), stale ones reclaimed at start (`internal/app/plugin_control_process_linux.go:13-30`,
  `internal/app/plugin_control_process.go:454-461`).
- Plugin catalog snapshots `$TMPDIR/veer-plugin-catalog-*` (transient,
  `internal/app/plugin_hot_reload.go:81-82,221-250`).

### 5.6 Configuration

`config.json` is read, never written, by the daemon (`internal/app/run.go:124`);
deploy.sh backs it up and restores it on rollback (`deploy.sh:1759-1762`).
System accounts are read from `/etc/passwd`, `/etc/shadow`, `/etc/group`
(`internal/app/system_accounts.go:32-36`).

---

## 6. Retention and pruning

There is no background DB janitor; trimming happens inline.

| data | rule | where |
|---|---|---|
| plugin_audit_logs | after each insert: delete `id <= (id of the 10001st newest row)` → keep newest 10 000 globally | `internal/store/db_plugin_audit.go:5,24-29` |
| plugin_logs | after each batch insert: per touched plugin keep newest 5 000, then globally keep newest 50 000 | `internal/store/db_plugin_logs.go:9-12,39-55` |
| plugin_logs writer | in-memory queue 2048; batches of 64 or every 250 ms; overflow and failed writes are counted as dropped, not retried | `internal/app/plugin_control_log_persistence.go:14-19,110-187` |
| web_session_revocations | on reload (≥ 15 s since last): `DELETE ... WHERE expires_unix <= now` | `internal/app/web_auth.go:53,701-741` |
| plugin_event_deliveries | deleted on successful delivery; `dead` kept until API delete/retry; insert refused above 2048/plugin or 16 384 global | `internal/app/plugin_control_events.go:39-40,790-800`, `internal/store/db_plugin_event_deliveries.go:42-97,221-246` |
| plugin_operations | deleted only by the plugin, only in terminal status; ≤ 1024 rows and 64 MiB per plugin | `internal/store/db_plugin_operations.go:269-276`, `internal/app/plugin_control_operations.go:18-21` |
| plugin_resource_migrations | deleted on commit or rollback; all rolled back at startup | `internal/app/plugin_resource_migration.go:503-634` |
| plugin_net_transactions | deleted on completion/rollback; failed recovery keeps the row as a fence | `internal/app/plugin_control_net_journal.go:149-154`, `internal/app/procmgr.go:588-592` |
| plugin data purge | uninstall with `purge_data`: delete from plugin_event_deliveries (as target or source), plugin_operations, plugin_owned_resources, plugin_resource_migrations, plugin_resource_schemas, plugin_runtime_status, plugin_records, plugin_states in one tx; refused while plugin_net_transactions exist; logs and audit stay | `internal/store/db_plugin_records.go:16-43` |
| staging | > 24 h or undecodable, at each package-manager construction | `internal/app/plugin_package_stage.go:575-593` |
| history | newest 10 per plugin | `internal/app/plugin_package_apply.go:685-699` |
| blob uploads | whole `blob-uploads/` removed at store construction | `internal/app/plugin_blob_store.go:127-132` |
| blob data | per plugin on purge | `internal/app/plugin_blob_store.go:789-814` |
| binary versions | none automatic; install refused at 4 versions / 1 GiB | `internal/app/plugin_process_binaries.go:680-705` |
| restore staging | removed after `applied`; kept on `failed` | `internal/app/plugin_state_restore.go:569-632` |
| backup temp | `.veer-plugin-backup-*` next to output, removed by defer | `internal/app/plugin_state_backup.go:104-108` |

---

## 7. Concurrency

### 7.1 Within one daemon

- SQLite serialization: WAL readers run concurrently; every writer is either
  `BEGIN IMMEDIATE` (all `db.Begin()`) or an autocommit statement, both
  waiting up to 5 s on `SQLITE_BUSY` (2.1). Pool size is unbounded.
- Goroutines that write:
  - HTTP handlers (one goroutine per request): rules/sites/ranges/egress NAT
    (`internal/app/api.go:1288-3501`), IPv6 assignments
    (`internal/app/api_ipv6.go:116-196`), managed networks and reservations
    (`internal/app/api_managed_networks.go:491-713`,
    `internal/app/api_managed_network_reservations.go:201-351`), plugin data
    (`internal/app/api_plugin_data.go:490-671`). Pattern: begin → validate by
    reading inside the tx → write → commit → only then poke the runtime
    (`pm.redistributeWorkers()`), e.g. `internal/app/api.go:1950-1990`.
  - `recordPluginAudit`: two autocommit statements (insert, trim), not
    atomic (`internal/store/db_plugin_audit.go:17-29`), from API and runtime.
  - Plugin log writer: one goroutine, autocommit multi-row insert + trims
    (`internal/app/plugin_control_log_persistence.go:110-187`).
  - Plugin control runtime (handlers, timers, event delivery, workers):
    records/secrets in transactions (`internal/app/plugin_control_runtime.go:3173-4269`,
    `:5889`), runtime status upserts (autocommit), event deliveries (one tx
    per publish, `internal/store/db_plugin_event_deliveries.go:60-96`),
    operations (autocommit compare-and-swap on `revision`), ownership and
    resource transactions (`internal/app/plugin_resource_ownership.go:223-1141`,
    `internal/app/plugin_resource_transaction.go:120,284`), net journals
    (`internal/app/plugin_control_net.go:980`, `internal/app/plugin_control_net_journal.go:337`).
  - Resource migration staging/commit/rollback, one tx each
    (`internal/app/plugin_resource_migration.go:416,507,540`).
  - Secret migration/rotation: one tx over all plugin_records and
    plugin_operations (`internal/app/plugin_secrets.go:584-648`).
  - Web session revocations: autocommit insert and prune
    (`internal/app/web_auth.go:713,750`).
- In-process locks that order DB work:
  - `pluginSecretStore.operationMu`: readers = encrypt/decrypt and the
    operations API (`internal/app/plugin_control_operations.go:409-413`),
    writer = migrate/rotate (`internal/app/plugin_secrets.go:569-578,825-826`);
    `pluginSecretKeyFileMu` around keyring file I/O (`:67`).
  - `pm.pluginPackageMu`: every package/repository API call and secret
    rotation (`internal/app/api_plugin_packages.go:352-359`,
    `internal/app/api_plugin_secrets.go:24-25`).
  - `pluginMutationGate`: one plugin change or background reconcile pass at
    a time; a pass journals touched resources in plugin_resource_migrations
    and blocks other writes to them ("plugin resource migration is pending")
    (`internal/app/plugin_mutation_gate.go:4-27`,
    `internal/store/db_plugin_resource_schemas.go:82-94`).
  - `store.pluginStateGeneration`: an in-process counter bumped on every
    plugin_states write, used for cache invalidation; another process's
    writes are not seen (`internal/store/db_plugin_states.go:10-16`).
  - Blob store mutex and per-plugin upload generations
    (`internal/app/plugin_blob_store.go:87-98`).

### 7.2 Across processes

- Hot restart is `systemctl restart` with `KillMode=process`
  (`deploy.sh:493,1991-2001`): the old daemon runs its full shutdown (API
  drain ≤ 15 s, `pm.stopAll`, probation clean-shutdown markers, handoff files,
  `db.Close`) and exits before the successor starts (`internal/app/run.go:197-207`).
  Two daemons never have `forward.db` open at once in the Go design, but
  surviving userspace workers and the plugin process keeper keep running
  (they do not open the DB). Successor reads the handoff files from 5.1/5.3.
- `web_session_revocations` is re-read every 15 s so that a revocation by
  "the other side of a hot restart" is seen (`internal/app/web_auth.go:685-741`);
  in-memory revocations whose DB write failed are kept.
- `veer plugin backup` opens the live DB concurrently, **runs the schema
  migration on it** with the CLI binary's schema, and `VACUUM INTO`s it
  (`internal/app/plugin_state_backup.go:98-127`). A Rust CLI against a Go
  daemon (or the reverse) would add columns/indexes under the running
  daemon.
- `veer plugin restore` stages next to the DB while the daemon runs; the
  swap happens only at the next daemon start.
- No cross-process lock exists on `plugins.veer-state` or the keyring;
  serialization is in-process only. The backup CLI copes with concurrent
  change by fingerprint-and-retry.
- Kernel module lease uses `flock` on `/run/veer-kfuncs/{init.lock,lock}`
  (5.4).

### 7.3 Ordering assumptions worth preserving

1. Restore swap before DB open; schema reconcile before any recovery.
2. Package transaction recovery (files) before resource-migration rollback
   (DB) before network journal recovery (host state) before secret
   migration (2.8). Package recovery of `runtime_prepared` commits the DB
   migration that step 3 would otherwise roll back.
3. API handlers commit before triggering dataplane work; dataplane never
   holds a DB transaction open.
4. Keyring written (transitional) before re-encryption commits; final
   keyring written only after commit (3.4).
5. TLS key written before certificate; session key linked, not renamed.
6. Probation `clean_shutdown` written during `stopAll` before exit.

---

## 8. Riskiest contracts (for the Rust rewrite)

1. **Secret envelopes and AAD** (3.2–3.3): AES-256-GCM with the exact AAD
   string, the `$`/field/`$[...]` path encoding including Go's HTML escaping
   in `json.Marshal`, strict envelope decoding, keyring id derivation and the
   two-phase rotation. Any deviation makes secrets unreadable by one binary.
2. **Schema reconcile semantics** (2.2, 2.9): name-only detection,
   skip-on-duplicate unique indexes, AUTOINCREMENT ids, defaults on every
   column, upserts depending on `ux_*` indexes, and the error-message parsing
   of expression-index names.
3. **Strict JSON files** (2.9, 4.3): `DisallowUnknownFields` everywhere in
   `plugins.veer-state`, the restore journal, blob headers and
   `plugin_net_transactions.state_json`; absolute paths embedded in
   transaction/restore journals; PascalCase `records_json` in
   `plugin_resource_migrations`.
4. **Startup recovery order and cross-binary journals** (2.8, 4.5, 4.8,
   4.13): a half-done package transaction, resource migration, restore or
   key rotation left by one binary must be finished by the other; the
   probation `clean_shutdown` handshake triggers automatic rollbacks if
   missed.
5. **Timestamp text formats** (2.6): SQL millisecond `…%fZ` vs Go
   RFC3339Nano, compared and sorted as strings in several places.

## 9. Open questions

- **UNSURE**: `synchronous` level and other modernc defaults; confirm with
  `PRAGMA synchronous` on a live install before choosing the Rust driver
  settings.
- **UNSURE**: whether `VACUUM INTO` output keeps WAL mode in its header; the
  daemon re-applies WAL on open either way.
- **UNSURE**: exact literal of `managednet.IPv6AssignmentModeSingle128/Prefix64`
  (`single_128` per the column default; prefix value not read).
- **UNSURE**: whether the `ux_plugin_records_key` error-mapping branches
  are reachable (2.5).
- Not covered here: detailed field lists of `kernelHotRestartMetadata`
  sub-structs and plugin net mutation metadata; see the source lines cited.
