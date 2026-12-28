# Plan for Rewriting the Veer Main Program in Rust (RIIR)

English | [简体中文](RIIR.zh-CN.md)

Status: draft, 2026-11-25. Branch `riir`.

## 1. Goals and scope

**Baseline**: the Go version `d136a63c80431695fff77fffbe647f11cfa232a1` (local tag `riir-go-baseline`, which is dev of 2026-11-25 and the version PVE is running). All comparisons, compatibility and A/B tests are against it.

**What is rewritten**: `main.go` and `internal/`, about 145,000 lines of Go without tests (128,000 of them in `internal/app`), plus 134,000 lines of tests.

**What is not rewritten**:
- the eBPF C programs (`internal/app/ebpf/*.c`);
- the WebUI (`internal/app/web`);
- plugins, the plugin SDK, the plugin worker and the keeper (these are Rust already);
- `deploy.sh` and `bootstrap.sh`: adjusted only where the way of building changes.

**Done means**: the Rust version can replace the Go version in place.
- The configuration file, the database, the files in the installation directory, the HTTP API, the command line and the pins on bpffs all stay the same, and existing installations need no migration.
- A hot restart from the Go version to the Rust version, and from the Rust version back to the Go version, keeps NAT connections and rule counters. This is also how to switch and to roll back.
- The existing black-box integration tests and CI pass, including the builds for several architectures and the kernel matrix.
- The A/B comparison shows no loss of function; performance and memory are no worse than with the Go version.

**Why**: mainly the ABI; memory is a secondary gain.
- The Go version maintains by hand about 58 eBPF map structures that correspond to C structures, kept in line by hand-written byte-order encoding and size checks.
- Without cgo it cannot carry plugin libraries with a C ABI, so plugins can only run in separate workers, worked around with a socket protocol plus "system calls local to the worker".
- Low-level interfaces such as netlink, ioctl, the handover ABI of kfuncs and SCM_RIGHTS are all awkward to write in Go.

The Rust version can match the eBPF structures with `#[repr(C)]` and types generated from the headers, and host, worker, SDK and plugins can share type crates. The real memory of the main process is expected to drop by 20 to 30 MB; forwarding performance does not change, because forwarding is entirely in eBPF.

## 2. Contracts that must not change

Each kind below is taken stock of in a list of its own under `docs/riir/`. The rewrite is checked against these lists item by item.

Only these external contracts have to be compatible with the Go version. What is outside the lists need not follow Go line by line (confirmed by the user on 2026-11-25): internal structure, algorithms and concurrency can all be refactored and optimized as long as the function is the same; the wording of other errors and logs can change as long as the meaning stays; bugs of the Go version can be fixed along the way. Every intended difference in behaviour is recorded in the porting report and treated as expected in the A/B comparison. For the details see `docs/riir/CONVENTIONS.md` §1.

| Kind | List | Contents |
|---|---|---|
| Configuration and command line | `config-cli.md` | Every key of config.json with its default and checks; the subcommands of `veer` with their output format and exit codes (parsed by deploy.sh); internal process modes; environment variables; signals; files in the installation directory; the order of start and exit |
| HTTP API | `api.md` | Request and response of every route; authentication (bearer, sessions, CSRF, the plugin administrator token, retired in favour of the single API key); TLS; static files; the fields the WebUI depends on |
| Storage | `storage.md` | Tables, indexes and the order of migrations of forward.db; formats of key files; the plugin state directory; forward compatibility when rolling back to the Go version |
| Kernel dataplane | `dataplane.md` | eBPF objects, programs and the layout of tail calls; type, key and value layout and size computation of every map; load-time settings; ways of attaching; pin paths on bpffs; the reconcile and maintenance loops; the handover in a hot restart |
| Plugin host | `plugins.md` | The manifest; the protocol between host and worker; host API methods; resources, events, timers; the plugin dataplane; managed processes and the keeper; packages, repositories and signature checks |
| Network services | `netservices.md` | The worker protocol of userspace forwarding; managed networks, DHCP, RA, IPv6 assignment; the parts of egress NAT outside eBPF; netlink subscriptions |

## 3. Architecture

### 3.1 Division into crates

Everything goes into the existing Cargo workspace, under `crates/`.

**The structure follows the Go packages one to one and is not divided anew by subsystem.** `internal/app` is one big package of 127,000 lines that refer to each other, with all state on ProcessManager. Splitting it into crates by subsystem would first need the design of many interfaces across crates that do not exist in Go, and the port could not be compared file by file. So:
- `internal/app` becomes one crate, `veer-app`; every Go file (or group of closely related files) becomes one Rust module, whose beginning says which Go files it was ported from;
- the other small packages under `internal/` become crates of their own or modules of a combined crate.

| crate | The corresponding Go code |
|---|---|
| `veer` (the executable) | `main.go` |
| `veer-app` | `internal/app` (with the module sources embedded by `kernel/source.go`) |
| `veer-model` | The types with JSON tags of the small packages kernelcap, managednet and netinfo, generated from the Go sources by `scripts/riir/typegen`. The types of `internal/app` itself are generated into the `model` module of `veer-app`, so that ported code can write methods for them directly, as in Go |
| `veer-gocompat` | Reproduces behaviour of the Go standard library: JSON encoding and decoding, time formats, the output format of the `log` package, number formats of `fmt`, hashes such as FNV/fmix; also `internal/hostvalue` |
| `veer-store` | `internal/store`, and `db_*.go` of `internal/app` |
| `veer-sys` | `internal/netinfo`, `nlretry`, `netutil`, `ipcmd`, `ipcsec`, `socketio`, `procrun`, `tproxysetup`, `kernelcap` and `hotrestart`, each as a module |
| `veer-unixcrypt` | `internal/unixcrypt` |
| `veer-netservice` | `internal/netservice` |
| `veer-managednet` | `internal/managednet` |
| `veer-ebpf` | Veer's use of cilium/ebpf: loading objects, system calls for maps and programs, pins, attaching, replacing maps, folding settings (already verified in phase 1) |
| `third_party/aya-obj` | aya-obj 0.2.1, vendored, with a small patch |

The plugin worker and the keeper stay as they are and are embedded into the main program in the present way. The types of the protocol between host and worker are first implemented in the Rust host; once both sides are stable they are moved into a shared crate.

### 3.2 Runtime and main dependencies

- **Async runtime**: tokio, for HTTP, timers, netlink subscriptions and child processes. Blocking system calls (walking maps, loading eBPF) run on dedicated threads.
- **HTTP and TLS**: hyper/axum and rustls. Self-signed certificates are generated with rcgen.
- **SQLite**: rusqlite (bundled). The file format is the same as that of modernc.org/sqlite, which the Go version uses, and the migrations are copied one by one.
- **eBPF**: aya-obj parses ELF/BTF and does the relocations; the system calls for loading, pinning and attaching are our own. For the reasons see 3.3.
- **netlink**: netlink-packet-route and netlink-sys; genl and special messages are encoded by ourselves. For the pitfalls the Go version met, see the netlink notes in the memo.
- **Serialization**: serde/serde_json. Field names and the behaviour of `omitempty` and `omitzero` have to match the Go version, because the WebUI depends on them.
- **Signature checks (TUF/sigstore)**: decided after `plugins.md` has taken stock of what the Go version does. This is the least mature part of the Rust ecosystem; if necessary we write it ourselves after the Go implementation.

### 3.3 The eBPF loader

The Go version depends on three abilities of cilium/ebpf:
1. **MapReplacements**: replacing maps of the same name in the object by maps pinned in a hot restart;
2. **setting a `.rodata` constant and freezing it**: the constant is `forward_load_traffic_stats`;
3. **rewriting instructions before loading**: `foldKernelLoadSettings` folds the instructions that read the setting into immediates.

The high-level loader of aya is a fixed pipeline that supports neither of the first two. libbpf-rs supports replacing maps, but its relocation records would overwrite the folded instructions, and the C dependencies libbpf, libelf and zlib would have to be cross-compiled.

So aya-obj does the parsing and the relocations: `relocate_maps` accepts map fds of our own, and the instructions of functions can be rewritten directly after the relocation. The system calls for loading, pinning and attaching are our own. Replacing and folding can then match the Go version item by item, and everything is plain Rust, so the worker's present cargo-zigbuild for four targets can be used.

The dataplane list also names other points the loader has to reproduce exactly:
- Objects are compiled with `-mcpu=v1`; maps use the old 20-byte `SEC("maps")` definition; one `SEC("xdp")` contains several programs.
- Besides folding the settings, all calls of `ktime_get_ns` in the TC programs are replaced by `ktime_get_coarse_ns`.
- The kfunc relocations of the veer_kfuncs module have to be handled: the BTF ids come from the module's BTF and are passed in through fd_array.
- Replacing maps must be able to give any fd to a map of any name. In a hot restart, the flows, nat_ports and nat_peers the predecessor is using are taken over under their own names when they are the maps the successor would create, else as the old bank under names of the form `*_old_*`, with a migration flag and an override of the capacity.
- The handover of attachments must not interrupt traffic:
  - cls_bpf filters are replaced in place on the same ifindex, parent, priority (forward 20/21, reply 10/11), handle (forward 10/11, reply 20/21) and protocol;
  - tcx links are pinned and updated in place by their priority anchors;
  - prog arrays are pinned so that tail calls do not break;
  - the XDP dispatcher is replaced with `XDP_FLAGS_REPLACE`.
- The verifier budget on 5.10 and 5.15 has no room left, so the generated instructions must be the same as in the Go version.

This design is first proven by the load verification of phase 1 (for the result see `docs/riir/spike-ebpf.md`), and the work goes on only after that has passed.

**Conclusion of phase 1 (2026-11-25, passed)**:
- On 6.12, 5.15.0-25 and 5.10.0-32, the 86 programs of TC (setting on and off), XDP (setting on and off) and the plugin XDP dispatcher match the Go version one by one: the number of original instructions, the number processed by the verifier, the number after translation and the kernel's program tag are all the same. I ran it once more independently on 6.12 with the same conclusion.
- cls_bpf, tcx and XDP attachments all work; after taking over maps pinned by a real Go daemon, the entries are complete and the connections were not cut.

What the production version has to change compared with the verification version:
- **Vendor aya-obj and patch it directly**: in `third_party/aya-obj`. The patch accepts the section names `xdp/veer_plugin_*` and `tc` (the verification version worked around this by renaming sections before parsing), recognizes extern kfuncs and turns `todo!()` into returned errors. Keep the patch as small as possible so that upstream can be followed later.
- **The path of kfuncs with a module**: the kfunc path with the veer_kfuncs module loaded has not been tested yet (the test machine does not have this module); it is an acceptance item that has to pass in phases 3 and 4.
- **What the verification version left out**: checking the specs of objects, adaptive capacity, copying layouts, the predecessor's side of a hot restart, taking over XDP, plugin objects, and the retry with a log after a failed load. These belong to directions A and B of phase 3.

### 3.4 The Go compatibility layer

The lists show one kind of risk again and again: the data or the fingerprint is itself the output of the Go standard library. These are not left to the subsystems but put together in the `gocompat` module of `veer-types`, tested byte by byte against samples generated with Go.

| Item | Behaviour of Go | Where it is used |
|---|---|---|
| JSON encoding | Structs are output in the order their fields are declared; map keys are sorted; `<`, `>`, `&` and U+2028/2029 are escaped in forms such as `\u003c`; floats use the shortest representation, with scientific notation such as `1e+21` for exponents below -6 or not below 21; a nil slice gives `null`, an empty slice `[]`; `json.Encoder` adds a line feed at the end | API responses; the claim fingerprint of managed processes (the sha256 of the result of `json.Marshal`); schema digests; the canonical JSON of plugin records |
| JSON decoding | `DisallowUnknownFields` strictly refuses unknown fields; field names match regardless of case; rules for converting numbers | API requests; the manifest; the plugin protocol |
| Arguments of host calls | `internal/hostvalue` converts types by JavaScript rules; some methods change their meaning with the number of arguments | The plugin host API |
| Error texts | English messages are returned as they are: the WebUI translates by the original text, plugins receive the original text, and some handlers decide between 404 and 400 by matching the message | The API, the host API |
| Deterministic numbers | DHCPv4 uses FNV-1a-32, the IPv6 seed FNV-1a-64, worker slots fmix64, and there are negative synthetic IDs | Managed networks, userspace workers |
| Session tickets | Every part of the HMAC input is followed by `\0`; base64url without padding; the ticket JSON has `v:1` | Web authentication: sessions issued by the Go and the Rust version have to be accepted by both |
| Rule IDs and rule revisions | IDs are kept stable by `candidate_rules` in `meta.json` (assigned by FNV); the revision is the first 8 bytes of the sha256 of little-endian packed data, with a mask of flags and the replacement of the parent interface of a bridge | Every flow stores both values; if the result differs, the NAT flows taken over become invalid |
| The envelope of secrets | AES-256-GCM with a fixed AAD; paths of nested fields are built with `json.Marshal` (which escapes `<>&`); key rotation goes through the keyring file in two steps | Plugin secrets: with a path built differently they cannot be decrypted |

### 3.5 Building and publishing

- Four targets are built with cargo-zigbuild, as for the worker: x86_64 and aarch64, each with gnu (glibc 2.17) and musl.
- eBPF objects, the WebUI and the worker are embedded with `include_bytes!`, in the same way as in the Go version.
- File names, directory structure and `VERSION` of the release packages do not change; `deploy.sh` need not know that the main program has changed its language.
- The output format of `veer version` stays: the `go:` line becomes `rust:`, and scripts read only the first line.

## 4. Phases and exit conditions

The next phase starts only after the exit conditions of the present one are met. When any step meets a problem that cannot be solved within its phase, the work stops (block), and the problem, the evidence and the options are reported to you for a decision.

| Phase | Contents | Exit conditions |
|---|---|---|
| 0. Baseline and plan | Record the baseline; take stock of the contracts; write this document | All 6 lists complete; this document final |
| 1. eBPF load verification | The Rust loader loads the TC, TC-stats and XDP objects, does folding, tail calls and attaching, and takes over maps pinned by the Go version | All programs pass the verifier on 6.12, 5.15.0-25 and 5.10, with the same number of processed instructions as the Go version or a reasonable explanation; traffic works after attaching through tcx and cls_bpf; maps left by the Go version can be taken over with complete entries |
| 2. Base layer | Create all crates and the porting conventions (`docs/riir/CONVENTIONS.md`); complete the lower crates in parallel: `veer-gocompat` with the type generator, `veer-model`, `veer-store`, `veer-sys`, `veer-unixcrypt`, `veer-netservice`, `veer-managednet` and the production version of `veer-ebpf`; change the integration tests so that all can be given an external binary | All unit tests of the lower crates (ported from the Go tests) pass; samples generated by Go match byte by byte; Rust can read and write databases made by Go, and Go databases written by Rust |
| 3. Port `internal/app` | In batches by dependency layer; in each batch several agents port a group of Go files in parallel, and I coordinate and merge | Every group has unit tests ported from Go, and they pass; after the last batch the Rust version can start with the configuration and database of an existing installation |
| 4. Integration and kernel matrix | All unit and integration tests; kernel-load-matrix; builds for four targets; privileged tests on the test machine and a test VM (for the inventory and grouping see `docs/riir/phase4.md`) | All checks of the present CI run against the Rust version and pass |
| 5. A/B comparison | The Go baseline and the Rust version under the same configuration and traffic: function, performance, memory, hot restart; rehearsals of the upgrade and rollback Go→Rust→Go; churn soak | No loss of function; the metrics listed in section 5 are no worse than with the Go version |
| 6. Switch | `riir` is merged into dev completely, and dev keeps only Rust: Go sources, Go tools and scripts that depend on Go are deleted from dev, and scripts, release and CI no longer need Go. After the tests on dev, the Go code of main is first archived in a branch of its own (named then), and main becomes Rust as well: Rust is the main line, and Go is only in the archive branch. Then release and deploy to PVE | After phases 4 and 5 are both complete; merging into dev, creating the archive branch, merging into main, releasing and deploying each need your confirmation. To be decided before merging into dev: whether the Go tests that the gate uses as a black-box driver are built in CI from the Go archive branch or `riir-go-baseline`, or rewritten in Rust; the OVH server deploys from dev, so merging into dev changes the version it runs, while merging into main and releasing change the version PVE gets |

### Working in parallel

- **Size of a group**: an agent is responsible for only 3,000 to 6,000 lines of Go at a time. More than that does not fit into the context of one agent and easily gets out of control halfway.
- **Working directory**: all agents work in one checkout, change only the crates or modules they are responsible for, and build in parallel with their own `CARGO_TARGET_DIR`. Agents do not commit; I review and commit to the local `riir` by group.
- **Test machine**: there is only one, and all privileged tests queue with flock.

**The batches of phase 3**, by the dependency layers inside `internal/app`:

| Batch | Contents | Approximate size (lines of Go) |
|---|---|---|
| 3a Base | Configuration, model helpers, database access, logs and start phases, common tools | About 10,000 |
| 3b Kernel and network | Loading, reconcile, maintenance, statistics, NAT, hot restart and the kfuncs module of the kernel runtime; network services; userspace workers | About 35,000 |
| 3c Plugin host | Manifest and catalog, worker protocol, host API, resources and state, events and timers, plugin dataplane, managed processes, packages, repositories and signature checks | About 63,000 |
| 3d Assembly and external interfaces | ProcessManager, HTTP API and authentication, command line, the order of start and exit | About 20,000 |

Before every batch I make a table of its Go files and give them to the agents; when groups of a batch call each other, the signatures are agreed on first and then written in parallel.

## 5. Verification and the A/B method

**Function**
- The black-box integration tests of the Go version start a real daemon and drive it through the API and network namespaces. The same tests run once against the Go baseline and once against the Rust version.
  - Most tests can already be given an external binary: `buildDataplanePerfBinary` reads `FORWARD_PERF_BINARY`, and 32 places go through it, among them egress NAT, IPv6 assignment, rule changes, NAT peers and the hot restart checks.
  - Some plugin integration tests use `os.Executable()` or build a binary themselves; phase 2 changes them one by one so that they can be given an external binary as well.
- Conclusion of the audit (2026-11-25): of the 321 test files of `internal/app`, only 17 files (65 tests) start an external daemon through `buildDataplanePerfBinary` and can be used directly for the Rust version. The other tests (including 105 plugin integration tests) call `ProcessManager` and `store` directly in the test process, so they can test only the Go implementation and cannot be pointed at a Rust binary. This coverage is made up in two ways: every group ports `_test.go` to Rust tests; and the plugin host gets a set of black-box tests that use only the API and the plugin protocol (the PPPoE black box, the coexistence of firewalls and the latency of the native echo are black-box tests already).
- Both versions start with the same configuration and database, and the output of all read-only APIs is normalized and compared field by field.
- The Playwright tests of the WebUI run against the Rust version too.

**Upgrade and rollback**
- Hot restart from the Go baseline to the Rust version: NAT connections, rule counters, plugin workers, the keeper and sing-box must all be kept, compared before and after with `veer-state.py`.
- Hot restart from the Rust version back to the Go baseline, with the same requirements.
- An upgrade rehearsal with the `deploy.sh` of the previous release.

**Performance and resources** (on the test machine or a test VM, under the same load)

| Metric | Method |
|---|---|
| Idle CPU | Sampled for 600 seconds, main process plus workers |
| Memory | PSS, RSS and anonymous memory, measured once idle and once under load |
| Start | The time from a cold start to readyz; how long forwarding is interrupted in a hot restart |
| Control plane latency | Duration of a reconcile; API latency (for example `/api/kernel/runtime` and `/api/plugins`); CPU while links flap |
| Forwarding | Throughput and BPF time per packet (with the topology of the performance comparison notes). The forwarding path has not changed; this confirms that nothing got worse |
| Stability | Churn soak: adding and removing rules, hot restarts, polling the API |

## 5.1 Intended deviations

In the following places the Rust version does not follow the Go version, and the A/B comparison leaves them out:

| Place | Go version | Rust version | Reason |
|---|---|---|---|
| `/debug/pprof/*` | The profiles of the Go runtime | The path and the authentication stay; an authenticated request always gets 501 with a text that says to sample with perf (`perf record -g -p <pid>`). Decided in 3d-2a; the original plan to output a CPU profile with pprof-rs was not carried out; add it if phase 5 needs a built-in CPU profile | Rust has no Go runtime; this is a debugging interface no script depends on. The only reader is the goroutine count of TestDaemonChurnSoak, and the driver patch of 4b skips it on a 501 |
| `net.http.request` of plugins | The Go transport adds `Accept-Encoding: gzip` by itself and decompresses transparently | Does not ask for gzip; the names of request headers are written in canonical case as in Go (5e found that hyper wrote them in lower case, since fixed) | The body the plugin gets is the same; only large responses that the server would compress take some more bytes on the wire |
| `veer version` | The second part has a `go:` line; `--json` has `go_version` | The text has a `rust:` line instead, with the format of the first line unchanged; the JSON keeps the field `go_version` with a Rust toolchain version such as `rust1.x.y` | deploy.sh reads only the first line; no JSON field is missing, so programs that read it do not fail |
| The usage text of `veer plugin contract` | Mentions a `--types-output` that does not exist | Kept as it is, without adding the parameter | A known small problem of the Go version, to be fixed on both sides together |
| `veer tls fingerprint -h`, `veer tls regenerate -h` | A panic by a nil pointer, exit code 2 (a bug of d136a63) | Prints the usage, exit code 0 | A fixed Go bug, found in 5e |

The static file service was listed here at first too (with the plan not to list directories and to answer only GET and HEAD), but the port copied the behaviour of `http.FileServer`: directory listings and the answers to other methods are the same as in the Go version, compared byte by byte in 5e, so it is not a deviation.

## 6. Risks and stop conditions

| Risk | How it is found | Response |
|---|---|---|
| Our loader behaves differently from cilium/ebpf, so the verifier fails or maps are incompatible | Phase 1, by comparison on three kernel versions | Fix the loader; stop when it cannot be fixed |
| Taking over from the Go version in a hot restart fails | Phase 1 takes over maps; phase 5 does the complete rehearsal | Must pass; stop when it does not |
| Details of the JSON output differ (missing fields, zero values, order) and the WebUI or scripts fail | Comparison of API output from phase 2 on | Handled uniformly with shared types |
| Differences between SQLite drivers; in a rollback the Go version opens a database written by the Rust version directly (deploy.sh does not back up forward.db) | Phase 2: read and write a database made by the Go version, then give it back to the Go version | Until the switch, the table structure of the Rust version is exactly that of the Go baseline, without new tables, columns or indexes; the text formats of timestamps are copied (SQL writes milliseconds plus `Z`, Go writes RFC3339Nano); unfinished work of the other side (package transactions, resource migrations, recovery, key rotation) is completed by the next program that starts, with the same logic on both sides |
| Immature libraries for signature checks | Direction D of phase 3 | Implement it ourselves and compare with the test data of the Go version |
| Not enough test resources: the test machine has only 1 GB of memory | Phases 3 and 4 | Ask you for a PVE test VM when needed; use CI as a parallel test resource (asking you before pushing the `riir` branch) |
| More work than expected | Review at the end of every phase | Update the estimates of this document and tell you |

## 7. Development constraints

- The Rust version is developed only on the `riir` branch. It is not merged into dev before it has caught up, because the OVH server deploys from dev. The Go version only gets bug fixes.
- Commits use the identity Unicode01 and carry no AI signature. Pushing branches, opening PRs and deploying are all asked about first.
- The rules for the test machine stay: prepare files in /dev/shm, serialize with flock, clean up at the end. PVE is production and is not used for tests.

## 8. Progress

- 2026-11-25: baseline d136a63 recorded, `riir` branch created.
- 2026-11-25: phase 0 complete, all 6 lists of contracts written.
- 2026-11-25: phase 1 (eBPF load verification) passed, see `docs/riir/spike-ebpf.md`.
- 2026-11-26: phase 2 complete, all lower crates written; for a summary of their interfaces see `docs/riir/lower-crates-api.md`.
- 2026-11-30: phase 3 complete, all of `internal/app` ported (for the groups see `docs/riir/batches.md`). Exit check: the Go version first made an installation (rules, sites, port ranges, egress NAT, managed networks and reservations, IPv6 assignments, native plugins with records), and then the Go version, the Rust version and the Go version started on it one after another; 45 read-only endpoints matched field by field, forwarding through userspace rules worked, the start and exit logs matched, and all exited normally after SIGTERM.
- 2026-11-30: phases 4a–4g complete (`docs/riir/phase4.md`): release builds, the CI gate and the QEMU/kernel matrix are all aimed at the Rust version, the Go black-box tests run as a driver against the Rust version, everything passed on the test machine and the PVE test VM, and no defect of the Rust version was found. For the plan of phase 5 see `docs/riir/phase5.md`.
- 2026-12-01: phase 4 complete. The history of `riir` was rewritten to remove the addresses of the test machine and PVE and then pushed for the first time (with the user's consent); both workflows on GitHub passed completely on 471c3db (17 jobs of plugin-release including arm64, release packaging for amd64/arm64); what CI brought up were all tests that depended on the host they were recorded on, and no defect of the Rust version.
