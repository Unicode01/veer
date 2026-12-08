# Porting conventions for the Rust rewrite

Every agent porting Go code to Rust follows these rules. The plan is
docs/RIIR.md; the contracts are docs/riir/*.md.

## 1. Source of truth

- The Go code at tag `riir-go-baseline` (commit d136a63) is the reference
  for **what the daemon does**, not for how. The user's rule (2026-11-25):
  the Rust version does not have to match Go line for line; refactor,
  simplify and optimise freely as long as the features work the same.
- **Must stay compatible** (Go and Rust have to interoperate, or users and
  tools see them): the config file and CLI flags; the HTTP API (paths,
  methods, status codes, JSON shapes the WebUI and scripts read); the
  database schema and every on-disk or pinned format (state files, bpffs
  paths, eBPF map layouts, hot-restart handoff — rollback to Go must work);
  the plugin protocol and worker ABI; the keeper protocol; anything hashed
  into a fingerprint or ID that is stored or compared across versions; log
  lines and error texts that tests, scripts or the WebUI match on.
- **Free to change**: internal structure, algorithms, data structures,
  concurrency (tokio instead of goroutines), the order of independent
  steps, and the wording of other errors and logs (keep their meaning). Go
  bugs and quirks may be fixed; list each one under "Go deviations" in your
  report so the A/B check knows to expect it.
- Read the Go file in this checkout (branch `riir` has the same Go code) or
  with `git show riir-go-baseline:path`.
- Every Rust module starts with a doc comment naming the Go files it ports,
  e.g. `//! Port of internal/app/egress_nat.go and egress_nat_linux.go.`
- Keep names recognisable where the code still maps one to one: Go
  `loadPluginCatalog` → Rust `load_plugin_catalog`; Go type
  `KernelRuntimeView` keeps its name.
- Check your work against the matching contract inventory in docs/riir/.

## 2. Crates and ownership

| Crate | Ports |
|---|---|
| `crates/veer` | `main.go` (binary `veer`) |
| `crates/veer-app` | `internal/app` (and `kernel/source.go`) |
| `crates/veer-model` | JSON-tagged data types of the small `internal/` packages (generated) |
| `crates/veer-gocompat` | Go standard-library behaviour; `internal/hostvalue` |
| `crates/veer-store` | `internal/store`, `internal/app/db_*.go` |
| `crates/veer-sys` | `internal/{netinfo,nlretry,netutil,ipcmd,ipcsec,socketio,procrun,tproxysetup,kernelcap,hotrestart}` (one module each) |
| `crates/veer-unixcrypt` | `internal/unixcrypt` |
| `crates/veer-netservice` | `internal/netservice` |
| `crates/veer-managednet` | `internal/managednet` |
| `crates/veer-ebpf` | the eBPF loader (cilium/ebpf as Veer uses it) |
| `third_party/aya-obj` | vendored aya-obj 0.2.1 with small patches |

Edit only the crate, modules or files you were assigned. If you need
something another crate does not have yet, do not edit that crate: write the
smallest private helper you need in your own code with a `// RIIR-NEEDS:`
comment, and list it in your report so the coordinator can move it.
Never edit the Go code, the eBPF C, the WebUI, the plugins or sdk/.

**Generated JSON types.** `internal/app`'s JSON-tagged types are generated
into `crates/veer-app/src/model.rs` (so app code can give them inherent
methods, as Go does); the other packages' into `crates/veer-model`. Use them,
add `impl` blocks in your own modules, and never edit generated files —
regenerate with `scripts/riir/typegen` (since phase 6 only in the history:
see crates/veer-model/README.md).

## 3. Go behaviour that must be reproduced exactly

Only where it crosses one of the compatibility boundaries of §1. Use
`veer-gocompat` for these; do not hand-roll them in other crates.

- **JSON** that leaves the process or is hashed (API responses, state
  files, database JSON columns, fingerprints, digests) is produced with
  `veer_gocompat::json` (Go `encoding/json` rules: struct field order, sorted
  map keys, `<>&` and U+2028/2029 escaped, Go float formatting, `null` for a
  nil slice/map, trailing newline only where Go used `json.Encoder`).
  Decoding follows Go too (case-insensitive field match, last duplicate wins,
  `null` leaves the default, unknown fields rejected only where Go used
  `DisallowUnknownFields`). Do not call `serde_json::to_string` on such data
  directly.
- **Times**: Go `time.Time` JSON is RFC3339Nano; zero time handling follows
  the Go field's tags (`omitzero` omits it, `omitempty` does not).
  Durations print like Go `time.Duration.String()` where Go printed them.
- **Logs**: use `veer_gocompat::log::printf!`-style helpers that write
  `YYYY/MM/DD HH:MM:SS message` to stderr like Go's `log` package. Keep the text of
  log lines that tests or scripts grep for; others may be reworded.
- **Errors**: use `anyhow::Error`. Where Go wrote `fmt.Errorf("prefix: %w",
  err)` use `.context("prefix")` / `anyhow!("prefix: {err:#}")` so that
  `format!("{err:#}")` equals Go's `err.Error()`. Errors reaching users,
  logs, plugins or HTTP bodies are always rendered with `{:#}`. Go sentinel
  errors (`errors.Is`) become small error types checked through
  `err.chain()`.
- **Numbers and hashes**: Go `int` is `i64`, `uint` is `u64`. FNV-1a, fmix64,
  sha256 prefixes and every deterministic ID follow the Go code bit for bit.
- **Kernel state tied to a thread**: Go's runtime keeps its OS threads, so
  Go code could ignore which thread did something. Rust threads end
  (plugin VM threads, blocking pool threads, scoped helpers), and some
  kernel state follows the thread, not the process: a child's
  `PR_SET_PDEATHSIG` fires when the thread that forked it exits (3c-4
  found worker processes killed this way; they now spawn on one launcher
  thread that never exits), and `setns`/`unshare(CLONE_FS)` change only
  the calling thread. Fork long-lived children from a thread that lives
  as long as they should, and run namespace changes on a thread that
  ends with the operation (Go's `LockOSThread` without unlock).

## 4. Platform and build

- Linux-only code is `#[cfg(target_os = "linux")]`, mirroring Go `_linux.go`
  files; the `_other.go` stubs become `#[cfg(not(target_os = "linux"))]` so the
  workspace builds and the portable unit tests run on the Windows host.
- `unsafe` only in `veer-ebpf` and `veer-sys` (syscalls, netlink, ioctl), each
  block with a `// SAFETY:` comment.
- Concurrency: tokio (multi-thread) for I/O, timers and HTTP; blocking
  syscalls and long map walks on `spawn_blocking` or dedicated threads.
  The lower crates are synchronous on purpose: every veer-store call (a
  write can wait up to the 5 s busy timeout), every `veer_sys::netlink`
  request and `nlretry` retry, and ipcmd/tproxysetup command runs block.
  Call them from async code through `spawn_blocking` (or a thread that owns
  the work), never directly on a runtime worker.
  Go `time.Ticker` → `tokio::time::interval` with
  `MissedTickBehavior::Delay`. Go mutex-guarded fields → the data inside a
  `veer_app::gosync` lock (std's, without poisoning). Keep lock ordering and
  the points where Go released a lock around a slow call; the
  `ProcessManager` rules are in the module docs of `procmgr.rs`.
- Dependencies: prefer pure Rust that cross-builds with cargo-zigbuild for
  x86_64/aarch64 gnu (glibc 2.17) and musl. Already chosen: tokio, serde,
  anyhow, thiserror, libc, rusqlite (bundled), rustls, hyper. Add others
  only when they do real work, and say why in your report.

Build and test (Git Bash):

```sh
source scripts/riir/env.sh   # Rust toolchain; zig as the Windows-host C compiler (SQLite)
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir   # absolute, on D: (C: is small); one implementer at a time shares it
cargo build -p <crate>
riir_test -p <crate>                               # portable tests on Windows (zig links them)
cargo zigbuild --release --target x86_64-unknown-linux-musl -p <crate>
```

- Windows-host tests run through `riir_test` (env.sh: `cargo-zigbuild test
  --target x86_64-pc-windows-gnu`). Plain `cargo test` links with the
  toolchain's GNU ld, and test binaries that link tokio net/process/signal,
  socket2 with parking_lot, or cap-std then crash before main
  (STATUS_ACCESS_VIOLATION). It is the linker, not those crates: do not
  avoid dependencies or features because of it.
- Tooling gotcha: the file-writing tools turn a single-backslash `\uXXXX`
  escape into the literal character. Write `\\u` in the source you hand
  them, or build the escape another way (the gocompat fixture generator
  uses a `u()` helper).

## 5. Tests

- Port the Go unit tests of the files you port; they are the specification.
  Linux-only tests are `#[cfg(target_os = "linux")]`; tests that need root or
  network namespaces are `#[ignore]` with a note, and you run them on the test
  box.
- When exact bytes matter (JSON, wire formats, hashes, DB rows), generate
  fixtures with a small Go program or test run against `riir-go-baseline`
  (in a scratch copy made with `git archive riir-go-baseline`; never add it to
  the repo's Go code), commit the fixture under your crate's
  `tests/fixtures/`, and compare byte for byte.

**Preferred: differential tests against Go.** For a function with many
inputs (parsers, normalizers, planners, encoders), write the inputs once as
a fixture (`tests/fixtures/<area>/cases.json`), add a Go test that runs the
real Go function on each case and writes one JSON line per case (stored as
`tests/gocompat/<area>_fixture_test.go.txt`, copied into a scratch Go
baseline tree (`crates/veer-app/tests/gocompat/go_source.sh <dir>`: d136a63,
tag `riir-go-baseline`; this tree has no Go since phase 6), cross-built with
`GOOS=linux go test -c` and run on the test box when the code is Linux-only).
Build and run the Go side with `GOTOOLCHAIN=go1.26.11`, the baseline's go.mod
toolchain: a newer local Go (1.27) changes encoding/json error
texts (`jsontext.Value` for `json.RawMessage`). Then commit its output
(`results.jsonl`), and have the Rust test produce the same lines with
`go_json_struct!` and compare byte for byte. Examples:
crates/veer-app/tests/config_fixtures.rs (60 config files) and
crates/veer-app/tests/model_roundtrip.rs (every generated type).

## 6. Test box

`ssh -i ~/.ssh/chainlocker_test_ed25519 root@<test-box>`. Before using it,
read C:\Users\Administrator\.claude\projects\C--Users-Administrator-Desktop-Unicode-veer\memory\test-machine-limits.md.
967 MB RAM and a small disk: stage in /dev/shm and delete it afterwards;
hold `flock /root/.veer-fw.lock` around anything that attaches programs,
creates namespaces, runs a daemon or builds big things; kill your own
processes by PID; never touch /root/chainlocker-tests. Never touch the
production PVE host (<pve-host>).

Root tests run only inside the wrapper
`flock /root/.veer-fw.lock unshare --net --mount sh -c "mount --make-rprivate /; mkdir -p /run/netns; mount -t tmpfs tmpfs /run/netns; mkdir -p /dev/shm/bpffs-X; mount -t bpf bpf /dev/shm/bpffs-X; ip link set lo up; export VEER_TEST_BPFFS=/dev/shm/bpffs-X; ..."`
(private network namespace, private /run/netns for named namespaces,
private bpffs). Tests and daemons that read /sys/class/net also need
`mount -t sysfs sysfs /sys; mount -t cgroup2 cgroup2 /sys/fs/cgroup;
mount -t bpf bpf /sys/fs/bpf` inside it: sysfs shows the network
namespace of whoever mounted it, so without a new mount /sys/class/net
lists the host's links (4b; crates/veer-app/tests/gocompat/blackbox_run.sh
has the full wrapper). udev never sees the wrapper's links either, so a
bridge a test creates keeps a MAC that follows its lowest port and moves
when a port joins; tests that pin a guest's neighbour entry for such a
bridge need `sh bridge_mac_pin.sh &` inside the wrapper (beside
blackbox_run.sh; it fixes each new bridge's MAC as udev does on a host).
Put it in a script file, scp it and run it with `sh`;
never inline it in an `ssh '...'` command: a quote inside once ended the
ssh argument early and the root suite ran in the host namespace, leaving
test links and default routes there. Check `ip -br link` (lo and ens18
only), `ip route show default` and `ip netns list` on the host before
and after a run.

## 7. Git

Do not commit, push, switch branches, or create worktrees. The coordinator
reviews and commits. Your report lists every file you created or changed.

## 8. Block rule

If something cannot be reproduced faithfully (a Go behaviour with no
reasonable Rust equivalent, a contract the inventory got wrong, a library
that cannot do what Go did), stop that item, explain it precisely (what,
where, evidence, options) in your report, and carry on with the rest only if
it does not depend on it.

## 9. Report

Final reply, at most 25 lines: what you ported (Go files → Rust modules),
tests ported and their results (Windows and Linux), Go deviations (behaviour
you changed on purpose),
`RIIR-NEEDS` items, blockers, files touched.
