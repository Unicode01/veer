# Phase 4 — integration and the kernel matrix

Exit condition (docs/RIIR.md §4): every check of today's CI runs against
the Rust build and passes. Phase 3 left the Rust daemon complete; this
phase moves the gates, ports the integration tests that the Go suite ran
in-process, and fixes what they find.

## 1. What CI runs today

Two workflows, both Go-centred (`.github/workflows/`):

| Job | What it runs | Go-specific parts |
|---|---|---|
| release.yml `package` | `release.sh amd64 arm64` (static Go binary per arch embedding the glibc and musl plugin worker, kfuncs support), `scripts/package-release.sh`, `veer version` checks (first line equals the tag) | `go build -ldflags -X main.buildNonce`, `debug.ReadBuildInfo` stamping |
| `portable` | deploy script checks, WebUI npm audit + e2e, `verify-plugin-release.sh portable`: `cargo test --workspace`, `go mod verify/tidy`, `go test ./...`, `go test -race ./...`, `go vet`, govulncheck, staticcheck | the Go test/vet/race/vuln steps |
| `core-dataplane` | `verify-plugin-release.sh core-dataplane`: 23 bundled plugin tests and 32 core TC/XDP/NAT tests from the Go test binary | Go test binary |
| `privileged` | 79 plugin integration tests (pattern), PPPoE black box (5 variants, `VEER_BINARY`), 8 firewall system tests (`FORWARD_PERF_BINARY`), netservice stop test | Go test binary, Go-built daemon |
| `flow-churn` | 20 flow purge / rule mutation tests, `TestDaemonChurnSoak` | Go test binary |
| `platform-build` | builds from source in debian 11, ubuntu 22.04, rocky 9, fedora, alpine 3.19 with the distro's toolchain (`verify-distro-build.sh`) | Go build in containers |
| `platform-runtime` | x86_64 and arm64 runners: eBPF build, `go test ./internal/app ...`, WireGuard WAN test, `verify-service-platform.sh`, core-dataplane gate | Go tests |
| `vpn-cores` | `verify-vpn-cores.sh` (real Mihomo and sing-box WANs) | Go-built daemon |
| `platform-vm` | QEMU alpine/rocky: deploy, plugin worker, reboot (`verify-qemu-platform.py --binary --test-binary`) | Go binary and Go test binary |
| `kernel-load-matrix` | QEMU distribution kernels + the runner's: load the embedded collections and plugin objects (`verify-kernel-load-matrix.py --test-binary`, Go `-test.run`) | Go test binary flags |
| `optional-kernel-module` | ubuntu-24.04/26.04: build veer_kfuncs, PPPoE packets plain/kfuncs, TC NAT through Veer, WireGuard, VPN cores (`verify-kernel-module.sh`) | Go binaries |

## 2. Inventory of the gate tests (scratchpad p4-inventory.py, 2026-11-30)

The gates name 164 Go tests. 34 drive an external daemon through its API
and network namespaces (FORWARD_PERF_BINARY, VEER_BINARY, or helpers that
reach buildDataplanePerfBinary): they can run unchanged against the Rust
binary. The other 130 call Go internals in-process: Rust has ported 47 of
them (some as `#[ignore]` root tests), 83 are not ported yet. Grouped by
Go file, the large ones are
kernel_runtime_plugin_pipeline_linux_test.go (15, 4.5k lines),
plugin_integration_linux_test.go (17, 1.7k), egress_nat_integration
(9, 3.1k), the firewall program/system tests (14, 2.8k), xdp fullnat (4),
kernel_runtime_stats (4), ipv6 assignment integration (4), rule mutation
(3), flow cache (5), and singles; about 25k lines of Go test code in all.

Go-driven black-box tests (34): core TC/XDP/egress NAT integration (16),
firewall system and coexistence (8, plus TestFirewallPluginLinuxIntegration),
LAN core generated egress NAT (2), TC rule mutation with an established
connection (2), the perf matrix, plugin pipeline stability and three
firewall perf/flood tests (5).

## 3. Approach

1. **Black-box first.** A Go test binary built from riir-go-baseline is a
   driver: pointed at the Rust `veer` (FORWARD_PERF_BINARY, VEER_BINARY),
   it exercises the Rust daemon through the same API, netns topology and
   packets as it does Go's. This is the fastest way to find behaviour
   differences and is the base of the phase 5 A/B. The same goes for the
   shell and Python gates (PPPoE black box, VPN cores, service platform,
   QEMU platform): they take a binary.
2. **Port the in-process tests** to Rust (`#[ignore]` root tests or
   env-gated like Go, run from scp'd scripts in a private netns on the
   box), in groups of 3-6k Go lines, one implementing agent at a time.
3. **Move the gates**: release.sh and package-release.sh build with cargo
   (zigbuild, x86_64/aarch64, the daemon static on musl, the worker for
   glibc 2.17 and musl, kfuncs feature), release.yml and
   plugin-release.yml run cargo test/clippy/audit instead of go
   test/vet/vuln, the Python matrix scripts call libtest filters instead of
   `-test.run`, the platform jobs install and boot the Rust binary.
4. **Run the real CI**: the workflows only run on GitHub (arm64 runner,
   azure kernels, QEMU on KVM). That needs the `riir` branch pushed and
   the workflows triggered on it: ask first, and scrub the test box and
   PVE addresses from the docs before any push.

Open decision for later (phase 6): whether the Go-built drivers stay as
black-box tests after the cutover (they need the Go sources) or are
rewritten in Rust.

## 4. Groups (in order; one implementing agent at a time)

| Group | Content | Status |
|---|---|---|
| 4a build and release | release.sh / package-release.sh / build-native-plugins.sh on cargo for amd64 and arm64 (static musl daemon embedding the glibc and musl workers, kfuncs feature, VEER_BUILD_NONCE, version stamping from the tag), release.yml, a release-mode size/startup check, the four plugin worker targets; platform-build retargeted (the static binary on each distro image instead of a distro toolchain build, or rustup in the image: decide and say why) | done: c84d805 (agent, coordinator review): release.sh builds veer with `cargo zigbuild --locked --release --target <arch>-unknown-linux-musl -p veer` (static non-PIE ELF embedding the eBPF objects and the gnu and musl workers of its architecture; `--features veer_kfuncs` for VEER_KFUNCS_SUPPORT=1; a random VEER_BUILD_NONCE per binary; `--remap-path-prefix` for Go's -trimpath; `cargo fetch --locked` for `go mod download`; without cargo-zigbuild the host architecture only, linked against the host libc); its two `go test` checks are crates/veer/tests/release_checks.rs (`--ignored`, built for the Linux build host), verify-plugin-manifests.sh builds a host veer with cargo, build-native-plugins.sh and release.sh follow CARGO_TARGET_DIR; nothing in the release flow calls Go (bootstrap's source build still installs Go and treats Rust as optional: follow-up). release.yml: no setup-go, timeout 90 min, the arm64 binary checked with `file` and qemu (first `version` line equal to amd64's). platform-build: bootstrap's source build in each image (its own Rust installer, release.sh amd64), then the static binary it built started there (version, help, plugin preflight finding the worker of the image's libc), the BPF weak-inline header check and the Rust ports of the Go tests the job ran; checked in a Debian 11 chroot on the box with a prebuilt binary (VEER_PLATFORM_BINARY), the source build itself only on GitHub. Box, kfuncs release builds, Go -> Rust: size amd64 42.6 -> 30.2 MB, arm64 39.8 -> 27.9 MB; `veer version` median 12.6 -> 1.3 ms; readyz on an existing install (startup harness, release binaries, identical results) 8.4 -> 8.2 s; idle CPU over 120 s daemon 0.09-0.10 -> 0.19-0.20 % (children 0.03-0.05 -> 0.01-0.02 %), daemon PSS 50-68 -> 21.5-23.4 MB, children PSS 35-44 -> 6.9-7.0 MB. opt-level 3 instead of "s": idle CPU 0.15-0.16 %, +21 % size, +4.5 MB PSS, +50 % build time, so the profile stays; the idle gap is the native plugin VM thread and runtime wakeups, not codegen (phase 5). Local release.sh amd64 arm64: 33 min on 8 cores, about 14 min per daemon (one codegen unit). Left for 4g/4h: both jobs on GitHub, the five source builds, arm64 on the arm64 runner |
| 4b black-box retarget | the 34 Go-driven tests, PPPoE black box (5 variants), churn soak, VPN cores, service platform against the Rust binary on the box (perf matrix and floods on the PVE test VM, ask first); fix the Rust bugs found; scripts take the binary to test | done (agent; the coordinator reran every group on the box), §5: the riir-go-baseline test binary drove the Go baseline daemon and the Rust release daemon (both kfuncs release builds, same tree, same kernel, alternating per group): core 16, firewall 9, LAN core 2, rule mutation 2, churn soak, PPPoE 5 variants, plugin pipeline stability, service platform. No Rust-only failure, so no Rust fix. Two core tests fail on the box for both daemons alike (subset overrides: 1 of 4 runs passed each; loopback matrix: Go 0 of 6, Rust 2 of 6, its hairpin cells; with its 4 uplink rules alone they pass), a shared behaviour for a follow-up. The churn soak's goroutine sample is a Go internal (Rust answers /debug/pprof with 501): a one-hunk driver patch (blackbox_driver.patch) skips it, fds are still checked. Then on a PVE test VM (4 cores, 8 GB, Debian 13, 6.12.100; user's OK, deleted after): verify-vpn-cores.sh with the real Mihomo 1.19.33 and sing-box 1.14.4 passes for both daemons (and the vpn_core real-core config check); the perf group: TestDataplanePerfMatrix passes every gate ratio for both, the firewall SYN and established floods pass for both, TestFirewallPluginThroughput's tcp_native_protected_vs_noop ratio straddles the gate's 0.88 for both (0.82-0.92 over alternating runs: VM noise on a thin margin, the per-packet path is the same eBPF object); the Go driver's firewall perf harness needed a patch (it checked for the control.js native plugins dropped). The two shared core failures were the test wrapper's: udev never sees its namespace, so a test bridge's MAC follows its lowest port and moves when a port joins, after the test pinned the guest's neighbour entry for it; with each new bridge's MAC fixed as udev fixes it on a host (bridge_mac_pin.sh, now in blackbox_run.sh and core_dataplane_run.sh) both pass 5 of 5 for Go and for Rust, as does 4e's hairpin test. The 7 black-box tests no gate runs pass for both |
| 4c plugin integration (in-process) | plugin_integration_linux_test.go and the rest of the privileged pattern's plugin tests (native plugins, host isolation, control net, net policy, tun/tap, crash recovery, WAN/LAN core, action apply) | done (agent; the coordinator reran every run on the box), §6: the 15 tests of plugin_integration_linux_test.go (17 Rust tests and 2 helper processes), the IPv6 plan integration test, the host isolation service test, the four applier-fake API cases (and three more plugin_runtime_test.go cases with that fake), the three lan_core bundled-tree cases and the second half of TestBackgroundReconcilePassDefersToAPIMutation ported; owned-link MAC, interface fault recovery, local calls and relative modules were already ported (checked; one manifest aligned). On the box all 33 Go originals and all Rust ports pass (plain and kfuncs, root and the whole unit suite): no Rust bug, no fix. A small seam (`as_plugin_runtime_data_applier` on the kernel and dataplane runtime traits) and test-only cleanups (nothing left under TMPDIR); the box runner masks /run/udev for Go's udev trigger. Scripts: plugin_integration_{build,run}.sh |
| 4d kernel plugin pipeline | kernel_runtime_plugin_pipeline_linux_test.go (the TC pipeline traffic tests 3c-9 deferred), XDP chain/fallback/egress, map handoff, netfilter plugin integration, ordered XDP->TC chain | done (agent; the coordinator reran every run on the box), §7: the 15 privileged TC pipeline tests (kernel_plugin_pipeline_linux/tests/root.rs over a port of Go's dataplane perf topology and probes, dataplane_perf_test_support.rs), the 3 TC egress tests, the TC fallback and XDP hot-restart handoffs, the orphan recovery after SIGKILL and the ordered XDP->TC chain (the "named" ones the live differential test covered, now their own tests with helper processes), TestPluginXDPDetachOwnershipLinuxIntegration and BenchmarkKernelXDPPluginChain (a timing test) ported; the netfilter, map handoff, sync/pin and chain/fallback ports checked and finished (an nft chain, a missing counter wait, Go's map-controller reads, env vars put back). On the box all 34 Go originals (and the benchmark) and all 40 Rust root tests pass (plain and kfuncs, twice each), and the unit suite (plain 1826, kfuncs 1834): no Rust bug, no fix. Scripts: plugin_pipeline_{build,run}.sh |
| 4e core dataplane (in-process) | egress NAT in-process tests, flow cache, fragments, hairpin, map layout copy, kernel_runtime_stats, the 18 flow purge/churn tests, the bundled plugin dataplane tests | done (agent; the coordinator reran every run on the box), §8: the 29 Go tests of the group's files that call Go internals: 18 ported (flow cache programs and established-flow cases, the hook added mid-stream, later fragments, the map layout copy, the egress NAT flow refresh, SYN retry, next-hop cache and transparent proxy cases, hairpin, the bridge neighbour keepalive, the flow prune scan time, the fdinfo map ID, the direct TC incremental reconcile, the PPPoE MSS clamp), 3 finished (embedded load smoke: tc-stats, validation and the XDP dispatcher; direct TC cleanup: the generations' maps; the layout copy plan), 8 checked complete, over a new test support module (core_dataplane_test_support.rs: Go's egress NAT topology and helpers, the rule mutation steady client) and 4d's (its TC runtime and packet_observer helpers moved there). On the box 28 of 29 Go originals and the same 28 Rust ports pass (plain and kfuncs); TestKernelTCHairpinReachesForwardFromGuest fails for both in the namespace wrapper, an environment effect (the bridge's MAC follows its ports there, udev does not see the namespace) that 4b's loopback matrix hairpin cells probably share. No Rust bug, no fix. Scripts: core_dataplane_{build,run}.sh |
| 4f firewall plugin | the firewall program and ext-program tests (test_run on the plugin objects), benches and perf tests, the system tests' in-process parts | done (agent; the coordinator reran every run on the box), §9: the 10 Go tests of plugin_firewall_prog_linux_test.go and plugin_firewall_prog_ext_linux_test.go (BPF_PROG_TEST_RUN against both entry points of plugins/firewall's firewall.o, and the tc_egress program) and the two benchmarks (timing tests) ported to plugin_firewall_prog_linux_tests/, with Go's key and frame builders checked against the literals of plugins/firewall/src/tests.rs; veer-ebpf's `RunOptions` gained cilium's `context` (Go's TC runs pass a struct __sk_buff, its XDP runs on an interface a struct xdp_md). On the box all 10 Go originals and both benchmarks pass, and all 10 Rust ports and both benchmark ports pass (plain and kfuncs) with the same firewall.o; the ports' first run failed one test on a frame builder of the port (an IPv6 frame with an IPv4 destination), fixed in the test: no Rust bug, no fix. The system, coexistence, integration and perf tests start a daemon (4b's black-box runner drives them). Scripts: firewall_prog_{build,run}.sh |
| 4g gates and matrix | plugin-release.yml jobs on Rust (portable: cargo test/clippy/audit, WebUI e2e against the Rust daemon; the privileged, core-dataplane and flow-churn gates on the Rust test binaries and binary; kernel-load-matrix, platform-vm and optional-kernel-module scripts on libtest filters and the Rust binary) | 4g-1 done (agent), §10: verify-plugin-release.sh runs the Rust ports by exact libtest name and the Go tests that start a daemon through a black-box driver (go_driver_build.sh: the checkout's Go sources with blackbox_driver.patch through go's -overlay) against the Rust veer, every root run in one shared wrapper (netns_wrap.sh, now also under the five runners and the two phase 3 harnesses), prebuilt inputs through VEER_GATE_*, a skip still failing the gate; portable: cargo test after the eBPF build, clippy (correctness denied; `-D warnings` waits for clippy counts), cargo audit, the Go product checks dropped; the six plugin-release.yml jobs on rustup and cargo (Go only for the driver) and a new `wireguard` profile; verify-vpn-cores.sh and verify-service-platform.sh on the Rust binaries; bootstrap's source build without Go, Rust required; four ports the gates needed (netfilter performance, the VPN TC attachment rollback, the real-cores install, BenchmarkBuildManagedNetworkStatuses); a rustc lint baseline in Cargo.toml. On the box every root profile passed from prebuilt inputs (performance: its XDP, firewall-benchmark and netfilter parts; the TC matrix and firewall throughput need a bigger host), the unit suite plain and kfuncs: no Rust bug, no fix. 4g-2 done (agent), §11: kernel-load-matrix, platform-vm and optional-kernel-module on the Rust build: the guests and the runner run a static musl veer-app test binary by exact libtest name (the kernel load `--host` run in netns_wrap.sh), the platform guests deploy the static musl veer release.sh ships and run the Go daemon tests from the driver, the module job builds the kfuncs veer, the veer-app kfuncs test binary and the loader with cargo (or takes them prebuilt, VEER_KMOD_*) and runs its module and WireGuard checks in the wrapper; ports: TestLoadBundledPluginObjectsSmoke, TestOptionalKernelModuleWANRecovery, and scripts/kfuncs-test-loader as veer-ebpf's `veer-kfuncs-test-loader` (the Go program deleted); a VM kit (qemu_matrix_build.sh, qemu_matrix_vm.sh). On the box (KVM now there): the kernel load tests on the host and on its 6.12, 5.10.0-32 and 5.15.0-25 images, the guest dataplane part, the service platform check, verify-kernel-module.sh end to end but the VPN cores phase, the Go module originals, the touched modules' root tests and the unit suite plain and kfuncs: no Rust bug, no fix. Then the coordinator ran the VM kit on a PVE test VM (nested KVM; §11): the four pinned kernels, the alpine and rocky guests and every module phase including the VPN cores pass |
| 4h CI on GitHub | push `riir` (ask), run both workflows, fix until green | done 2026-12-01 (user's OK to push): riir's history was rewritten first so that no commit carries the test box or PVE address (docs/riir/CONVENTIONS.md and spike-ebpf.md; every commit after the first got a new hash, the docs cite the new ones), then pushed and both workflows dispatched on it. Release passed at once (amd64 and arm64 packages). The gates took five runs; every failure was a test recorded on one host, none a Rust bug: the API corpus had fonts/LICENSE.txt from a Windows checkout (CRLF; now eol=lf), a firewall test printed its day-old-entry case as `skipped:` (now Go's wording), the catalog corpus named the box's kernel release and was recorded as root, `plugin init`/`build` and the catalog's architecture cases follow the host's architecture (arm64 runner), veer-ebpf's raw instruction counts follow the runner's clang. Final: plugin-release run 46451701913 (all 17 jobs, arm64 included, clippy correctness and cargo audit clean) and release run 46456316296 on 471c3db. CI does not run the `performance` and `stability` profiles (pre-release checks by hand), so the firewall throughput margin moves to phase 5's forwarding group |

Leftovers from phase 3 that land here: 3c-3's four runtime-applier fake
tests (4c), the lan_core bundled-tree cases of plugin_runtime_test.go
(4c), BenchmarkBuildManagedNetworkStatuses (4e), the half of
TestBackgroundReconcilePassDefersToAPIMutation without HTTP (4c), tests
that leave directories under TMPDIR (userspace_hotrestart, procmgr_ipc,
plugin_control_process), the one-off handoff_file_follows_go failure.
The 4c items and the TMPDIR leftovers are done (§6).

Leftovers from 4b: TestEgressNATTCSubsetOverridesIntegration and
TestLoopbackAccessMatrix failed in the test wrapper for both daemons: a
test bridge's MAC moved under a pinned neighbour entry; the runners now fix
new bridges' MACs as udev does on a host (§5); the firewall throughput gate's
tcp_native_protected_vs_noop margin (§5); the phase 3
harnesses startup_existing_install.sh and api_core_netns.sh do not mount
sysfs again in their namespace, so their daemons read the host's
/sys/class/net (reads only, and both daemons alike; fix when 4g moves
them). Done in 4g-1 (§10): both run in the shared wrapper, and
BenchmarkBuildManagedNetworkStatuses (4e's leftover) is a timing test.

## 5. 4b: the Go black-box tests against the Rust daemon (2026-11-30)

**Setup.** A `go test -c ./internal/app` binary of riir-go-baseline is the
driver; every daemon it starts is `FORWARD_PERF_BINARY` (the PPPoE black
box: `VEER_BINARY`). Each group ran against the Go baseline daemon and the
Rust daemon in turn, on the test box (Debian 12, 6.12.117 cloud kernel, 4
vCPU, 967 MB), both release builds with kfuncs support from the same tree
(Go: `go build -tags veer_kfuncs -ldflags=-s -w -trimpath`, 42.6 MB; Rust:
the 4a release binary of c84d805, 30.2 MB) with the same eBPF objects,
plugin workers, bundled plugin libraries (x86_64 gnu) and plugin eBPF
objects (clang-18 on the box). Every group runs in its own private network
and mount namespace (`blackbox_run.sh`): /run/netns on a tmpfs, sysfs
mounted again (without it /sys/class/net lists the host's links and every
test fails in its topology setup within 0.3 s), cgroup2 and a fresh bpffs
over /sys/fs/bpf. The PPPoE black box runs with
`VEER_PPPOE_BLACKBOX_SYSTEMD=0`: its default transient systemd unit would
start Veer in the host's namespaces. The kernel has no CONFIG_PPP: the
runner loads the box's out-of-tree PPP modules and makes /dev/ppp for the
run, and removes both afterwards. The host's links, default route, rules
and named namespaces were the same before and after every run.

**Results** (seconds as the tests print them; a group's tests run in one
driver process, as the CI gates run them):

| Test or script | Go | Rust |
|---|---|---|
| core: TestTCKernelIPv6Integration, ...IPv6RangeIntegration | PASS 14.3, 14.4 | PASS 13.7, 13.6 |
| core: the 4 TestXDPKernelIPv4FullNAT* tests, TestXDPKernelIPv6Integration | PASS 7.4, 4.6, 12.0, 12.2, 6.7 | PASS 7.4, 4.6, 12.0, 11.9, 6.7 |
| core: TestTCKernel/TestXDPKernelTransparentRejectsACKOnlyNewSession | PASS 11.1, 11.6 | PASS 10.9, 11.5 |
| core: TestEgressNATTCIntegration, ...XDPIntegration, ...UDPMappingRespectsNATType, ...KernelWildcardForwardCoexists, ...TCPathMTUAndFragments | PASS 7.1, 4.2, 14.0, 7.1, 7.0 | PASS 6.8, 4.1, 13.5, 6.9, 6.8 |
| core: TestEgressNATTCSubsetOverridesIntegration | flaky, 1 of 4 runs passed | flaky, 1 of 4 runs passed |
| core: TestLoopbackAccessMatrix | fails: 0 of 6 runs passed; its 4 uplink->guest rules alone 3 of 4 | flaky: 2 of 6 passed; the 4 rules alone 4 of 4 |
| firewall: the 6 TestFirewallSystem* tests | PASS 11.5, 13.3, 8.0, 10.7, 18.0, 22.4 | PASS 11.2, 13.2, 7.9, 10.7, 19.1, 21.8 |
| firewall: TestFirewallCoexistPPPoE, ...CoexistVPNCore, TestFirewallPluginLinuxIntegration | PASS 24.6, 13.1, 36.9 | PASS 27.1, 12.1, 36.8 |
| TestPluginLANCoreGeneratedEgressNATTCIntegration, ...ResolvesWANCoreEgressNATTCIntegration | PASS 7.8, 7.9 | PASS 7.4, 7.5 |
| TestTCKernelRuleMutationEstablishedTCPConnection, ...BridgeMemberChurnKeepsEstablishedTCPConnection | PASS 39.0, 44.6 | PASS 38.4, 44.4 |
| TestDaemonChurnSoak, gate profile 10/10 cycles (driver patch) | PASS 130.6 | PASS 126.5 |
| TestDaemonChurnSoak 5/30 cycles (driver patch) | PASS 172.8 | PASS 167.2 |
| TestDaemonChurnSoak, unpatched driver | - | FAIL at the first sample: `GET /debug/pprof/goroutine?debug=1: status 501` |
| PPPoE black box: plain, flow cache, IPv6, timer fence, auto redial | PASS 45.2, 31.6, 34.7, 21.0, 64.0 | PASS 43.6, 31.2, 33.9, 20.6, 58.6 |
| TestDataplanePluginPipelineStability (120 s, release gate profile) | PASS 127.6 | PASS 127.4 |
| verify-service-platform.sh (namespace lifecycle, worker launch in the unit) | passed (Go test binary) | passed (veer-app test binary, `VEER_PLATFORM_TEST_FORMAT=rust`) |
| verify-vpn-cores.sh (PVE test VM; the 4 daemon-driving VPN tests, TestPluginManagedProcess*/TestPluginBinary* in-process Go, the delegated-cgroup limits test) | PASS (TestVPNCoreLinuxIntegration 122.2, ...MultiExitLinuxIntegration 156.5, ...ChainedExitLinuxIntegration 19.3) | PASS (121.5, 156.9, 18.8) |
| TestDataplanePerfMatrix (PVE test VM, the gate's 7 TC pairs, 3 rounds of 6 s; paired ratio medians, gate: enabled 0.95, noop/observer/firewall 0.90, noop2/4/8 0.80) | PASS 42 of 42 samples; about 240 MiB/s; enabled 0.969, noop 0.967, observer 0.904, firewall 0.928, noop2 0.932, noop4 0.894, noop8 0.918 | PASS 42 of 42; about 240 MiB/s; 1.011, 0.906, 0.916, 0.936, 0.897, 0.961, 0.899 |
| TestFirewallPluginThroughput (PVE test VM, the gate's ratios; patched driver) | FAIL: tcp_native_protected_vs_noop 0.834 < 0.88 (every other case passes) | PASS (that case 0.893) |
| ...the tcp_native_protected_vs_noop case alone, 5 rounds, alternating | 0.861 FAIL, 0.922 PASS | 0.821 FAIL, 0.916 PASS |
| TestFirewallPluginSYNFlood, ...EstablishedFlood (PVE test VM) | PASS 314.3, 174.8 | PASS 313.2, 175.8 |
| core group again on the PVE test VM | all pass but TestEgressNATTCSubsetOverridesIntegration (2 of 4 runs passed) and TestLoopbackAccessMatrix (3 of 4) | all pass but the same two (2 of 4, 1 of 4) |
| the same two on the box, each new bridge's MAC fixed (bridge_mac_pin.sh), 5 runs | PASS 5 of 5, 5 of 5 | PASS 5 of 5, 5 of 5 |
| the same two on the box without it (control), 3 runs | passed 3 of 3, 2 of 3 | passed 2 of 3, 0 of 3 |
| black-box tests no gate runs (PVE test VM): TestEgressNATUserspaceForwardCoexists, ...KernelForwardCoexists, ...XDPLeavesLocalNetworksToKernel, the 4 TestIPv6AssignmentManagedAddressIntegration* (`FORWARD_RUN_IPV6_ASSIGNMENT_TEST=1`) | PASS 8.4, 7.8, 4.3, 5.2, 14.2, 10.8, 11.1 | PASS 7.9, 7.5, 4.4, 4.3, 14.3, 10.4, 11.4 |

No test failed on Rust that passed on Go in the same conditions, so 4b has
no Rust fix.

**Coordinator rerun** (same day, inputs from the committed
`blackbox_build.sh` with `BLACKBOX_RUST_VEER=<the 4a release binary>` and
`BLACKBOX_ARTIFACTS=<the 4a release clone>`; all seven groups once per
daemon, 06:20-06:48): every result as above, timings within a few percent.
TestEgressNATTCSubsetOverridesIntegration and TestLoopbackAccessMatrix
failed on Go and passed on Rust this time, with the same messages (backend
saw 198.18.0.2; the two uplink->guest hairpin cells refused): over all runs
the subset test passed Go 1 of 5, Rust 2 of 5, the matrix Go 0 of 7, Rust
3 of 7. verify-service-platform.sh passed with the Go test binary and with
the veer-app test binary (`VEER_PLATFORM_TEST_FORMAT=rust`). The host
state, cgroups and bpffs were the same before and after.

**Measured, for the phase 5 A/B** (Go / Rust; box numbers, one run each
unless said):

- Churn soak 10/10: shutdown for a hot restart 41 / 41 ms (both
  restarts); poller 3952 / 3838 requests, none failed; slowest
  /api/kernel/runtime and /api/stats/current-conns 2.70 / 2.54 s (they wait
  for the reconcile); descriptors 184 -> 184 / 158 -> 165, threads 39 -> 39
  / 49 -> 51, goroutines 30 -> 30 / -. With 30 leak cycles: descriptors
  176 -> 179 / 155 -> 158, threads 17 -> 29 / 51 -> 54, shutdown 123 / 41
  ms, slowest 3.02 / 2.52 s: no descriptor leak.
- Plugin pipeline stability (64 long flows, 16 active, new flows every 500
  ms, 120 s): long-flow payload 27.54 / 27.39 GB, 215 / 216 new-flow
  batches, 6880 / 6912 new connections.
- PPPoE black box iperf3 (3 streams of 8 or 4 s): plain 341, 333, 279 /
  346, 340, 290 Mbit/s; flow cache 348, 341, 283 / 337, 355, 287; IPv6 332,
  350, 269 / 344, 338, 276; LAN download through the flow cache 137037 /
  138677 packets from fast-path records; auto redial, new session after the
  event: AC terminate 1121 / 1115 ms, dropped session 11727 / 11699 ms,
  replaced access concentrator 17270 / 11559 ms.
- TestFirewallSystemFlowCacheUnaffected, packets left from fast-path
  records over 5 rounds: transparent 23863-24107 / 24002-24132 of about
  31000-32000, NAT 31292-32272 / 31310-31936 (all but a few).
- The first egress NAT on a fresh daemon takes 4 s to apply in both (the
  TC collection loads then).

**The two flaky core tests.** TestEgressNATTCSubsetOverridesIntegration's
first probe, right after the bridge-wide egress NAT reports `running`,
reaches the backend untranslated (`backend saw 198.18.0.2, want
198.19.0.1`). In TestLoopbackAccessMatrix the `uplink->guest` fullnat and
transparent kernel rules refuse the guest behind egress NAT (the hairpin
cells) while every other cell holds; the test's packet captures
(`FORWARD_LOOPBACK_MATRIX_DEBUG=1`) show the guest's SYN to
198.19.0.1:25001 passing the bridge port and the bridge unchanged and the
host answering RST, so the port's TC hook did not hairpin it. With the four
`uplink->guest` rules alone (`FORWARD_LOOPBACK_MATRIX_ONLY=uplink->guest`)
the hairpin works (Go 3 of 4 runs, Rust 4 of 4); with all 15 rules, which
this box reconciles one in-place update at a time (2, 4, 5, ... entries,
some with `attach=4` on the bridge ports), it mostly does not. Both daemons
fail the same way, with the same daemon log sequence and the same 4 s
first apply. On 2026-11-19 the matrix passed on this box in the host
namespace (Go c990824), and CI requires both tests: the box's timing
exposes a behaviour both share (planner or eBPF), not something the port
changed. Follow-up for Go and Rust alike, on the PVE test VM and in CI
(4g/4h); `BLACKBOX_OBSERVER="python3 blackbox_observe.py"` records the
daemon logs, the API state and every TC attachment during such a run.
**Resolved** (same day): the wrapper's moving bridge MAC (below, On a PVE
test VM).

**Test assumptions about Go internals.**
- TestDaemonChurnSoak reads the daemon's goroutine count from
  `/debug/pprof/goroutine?debug=1`; the Rust daemon answers every
  `/debug/pprof/` route 501 (api_pprof.rs). The driver patch
  (`crates/veer-app/tests/gocompat/blackbox_driver.patch`, applied by
  blackbox_build.sh) returns the sample without goroutines when the answer
  is 501, so the descriptor check still runs and threads are logged; the Go
  run is unchanged. RIIR.md §5.1 now says so (it had promised a pprof-rs
  CPU profile, which 3d-2a did not build: perf profiles the Rust daemon).
- Error wording seen in passing tests (allowed, CONVENTIONS §1): a plugin
  object that is not ELF is `parse eBPF object: parse ELF: Invalid ELF
  header size or alignment` in Rust, `parse eBPF object: bad magic number
  '[116 104 105 115]' in record at byte 0x0` in Go
  (TestFirewallSystemBrokenObjectFailsOpen logs it, nothing matches it).

**Scripts.** `verify-service-platform.sh` takes
`VEER_PLATFORM_TEST_FORMAT=rust` with `VEER_PLATFORM_TEST_BINARY=<veer-app
library test binary>` (libtest filters for
`plugin_control_netns_linux::tests::plugin_host_mount_namespace_service_lifecycle`
and `plugin_native_engine::tests::linux::root_plugin_native_worker_service_launch`;
an `--exact` filter that matches nothing is rejected first, since libtest
passes it). `verify-vpn-cores.sh` takes `VEER_VPN_TEST_BINARY=<go test
binary>` (for a test host without Go, cargo or node) and the daemon-driving
VPN tests start `FORWARD_PERF_BINARY` when it is set; it still downloads
the two cores unless `VEER_TEST_MIHOMO` and `VEER_TEST_SING_BOX` are given.

**On a PVE test VM** (2026-11-30, with the user's OK: a throwaway clone
of the Debian 13 cloud template, 4 cores like the GitHub runners, 8 GB,
6.12.100 cloud kernel, clang-19, deleted afterwards; the same 4b inputs:
the riir-go-baseline driver, both kfuncs release daemons, the 4a tree with
the plugin objects built there):
- verify-vpn-cores.sh with Mihomo 1.19.33 and sing-box 1.14.4 (the GitHub
  releases the script names, SHA-256 checked) passes for both daemons, run
  directly on the VM as CI runs it: `env FORWARD_PERF_BINARY=<veer>
  VEER_VPN_TEST_BINARY=<app.test> VEER_TEST_MIHOMO=<mihomo>
  VEER_TEST_SING_BOX=<sing-box> sh scripts/verify-vpn-cores.sh` from the
  tree with the script and scripts/rust-env.sh copied in. The script's
  `cargo test -p veer-plugin-vpn-core generated_configurations_pass_the_real_core_check`
  (skipped with VEER_VPN_TEST_BINARY) ran from a musl build of that test
  binary with the two cores: passes. TestPluginManagedProcessHandOffReleasesDelegatedControllers
  skips for both (it needs a delegated cgroup of its own).
- The perf group (`blackbox_box.sh run <work> <bin> "go rust" "perf"`,
  `BLACKBOX_PERF_SAMPLES` 3 and `BLACKBOX_PERF_SECONDS` 6 as in the gate):
  TestDataplanePerfMatrix passes and meets every gate ratio for both
  daemons (noop and observer near the 0.90 line for both). The firewall
  perf tests first failed for both at setup: riir-go-baseline's harness
  still required plugins/firewall/control.js, which the native plugins
  (532c255) removed, so the baseline's own gate would fail the same way;
  blackbox_driver.patch now drops that file from the check. With it the
  SYN and established floods pass for both; TestFirewallPluginThroughput
  failed for Go and passed for Rust on one case,
  tcp_native_protected_vs_noop (gate 0.88): run alone 5 rounds at a time,
  alternating Go, Rust, Go, Rust, it gave 0.861, 0.821, 0.922, 0.916, so
  both daemons straddle the line on this VM (the packets go through the
  same firewall object either way). `BLACKBOX_PERF_TC=0` runs the
  firewall tests without the TC matrix. Whether the margin holds on the
  GitHub runners is for 4h.
- The core group again: the two shared failures reproduce on 4 cores as
  well, for both daemons alike (subset overrides 2 of 4 runs passed for
  each; the loopback matrix Go 3 of 4, Rust 1 of 4; the same messages as on
  the box), so not the small box's timing. Their cause is the wrapper (4e
  found it on its hairpin test, §8): udev never sees a private namespace's
  links, so a bridge the test creates keeps `addr_assign_type` 1 and takes
  its lowest port's MAC, which moves when a port with a lower random MAC
  joins (the subset test adds a second downstream port; the matrix several
  guests), after the test pinned the guest's neighbour entry for the
  gateway to the old MAC. The guest's frames then reach the bridge's old
  address, a port's local MAC, so the host's stack takes them instead of
  the dataplane: un-NATed traffic (the backend saw the client's address)
  or a refused hairpin connection. On a host (CI) udev gives every new
  bridge a fixed MAC (MACAddressPolicy=persistent).
  crates/veer-app/tests/gocompat/bridge_mac_pin.sh does that inside the
  wrapper (it sets each new bridge's current MAC explicitly), and
  blackbox_run.sh and core_dataplane_run.sh start it
  (`VEER_TEST_PIN_BRIDGE_MAC=0` turns it off): on the box both tests then
  pass 5 of 5 for Go and for Rust, against 5 of 12 failing runs in a
  control without it. Not a Go or Rust behaviour, so no fix; a router whose
  bridge MAC changes under pinned neighbour entries would see the same.
- The black-box tests no gate runs (TestEgressNATUserspaceForwardCoexists,
  ...KernelForwardCoexists, ...XDPLeavesLocalNetworksToKernel and the four
  TestIPv6AssignmentManagedAddressIntegration*, gate
  `FORWARD_RUN_IPV6_ASSIGNMENT_TEST=1`, through `BLACKBOX_RUN` in the core
  group) pass for both.

**Rerun.** On the development host, from the riir checkout:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
# app.test, veer-go, veer-rust (release, kfuncs; BLACKBOX_RUST_VEER=<file>
# reuses a binary), tree.tgz and a .gz of each binary; BLACKBOX_ARTIFACTS=
# <release.sh clone> takes the plugin workers and libraries from there
bash crates/veer-app/tests/gocompat/blackbox_build.sh <out>
```

Copy `<out>/tree.tgz` and `<out>/{app.test,veer-go,veer-rust}.gz` (unpack
the binaries into one directory, /dev/shm on the box) and
`crates/veer-app/tests/gocompat/blackbox_{box,run}.sh`,
`blackbox_compare.py`, `netns_wrap.sh` and `bridge_mac_pin.sh` (one
directory; since 4g-1 the runners share the wrapper, §10) to the test
host, then as root:

```sh
sh blackbox_box.sh setup <work> <work>/tree.tgz    # plugin eBPF objects with clang-18
BLACKBOX_PPP_MODULES=<dir of the PPP .ko, kernels without CONFIG_PPP> \
  sh blackbox_box.sh run <work> <bin dir> "go rust" \
  "core firewall lancore mutation churn pppoe stability"
cat <work>/results/compare-rust.md               # pass/fail and timings, Go vs Rust
```

A group takes 2-3 minutes per daemon; `BLACKBOX_RUN` and `BLACKBOX_COUNT`
repeat single tests, `BLACKBOX_TAG` names a separate results directory.
The service platform check runs outside the namespace wrapper (it needs
systemd): `VEER_PLATFORM_TEST_BINARY=<app.test> bash
scripts/verify-service-platform.sh`, then the same with
`VEER_PLATFORM_TEST_FORMAT=rust` and the veer-app test binary
(`cargo zigbuild --tests --target x86_64-unknown-linux-musl -p veer-app`,
debug info stripped), under `flock /root/.veer-fw.lock`. Delete the work
and binary directories afterwards.

## 6. 4c: the in-process plugin integration tests (2026-11-30)

**Setup.** The Go originals ran from a `go test -c ./internal/app` binary of
riir-go-baseline, the Rust ports from the veer-app library test binary
(x86_64 musl, debug, plain and `--features veer_kfuncs`), on the test box
(Debian 12, 6.12.117 cloud kernel) with the same inputs: the bundled
wan_core, lan_core and vtolocal plugins with their x86_64 libraries and the
gnu plugin worker from the 4a release clone, and the echo example's
library. Every run is one private network and mount namespace
(`plugin_integration_run.sh`): /run/netns on a tmpfs, sysfs, cgroup2 and a
bpffs mounted again, loopback up, /run/udev masked (the host's udevd never
sees the namespace's devices, so Go's `udevadm trigger --settle` in
assertPluginOwnedLinkMACStable waited forever; without
/run/udev/control Go skips it, as the Rust port does), and TMPDIR a fresh
directory whose leftovers are listed. The host's links, default route,
rules and named namespaces were the same before and after every run.

**Where the ports live.** The net admin cases in
plugin_control_net_linux/tests.rs, namespaces and TUN/TAP in
plugin_control_netns_linux/tests.rs, the journal's crash recovery in
plugin_control_net_journal/linux_tests.rs, the control-runtime and bundled
plugin cases in plugin_control_runtime/integration_linux_tests.rs, the IPv6
plan in ipv6_assignment_runtime_linux/tests.rs, the lan_core bundled-tree
cases of plugin_runtime_test.go in plugin_runtime/bundled_tests.rs, the
applier-fake cases in api/plugin_tests.rs and plugin_runtime_update/tests.rs
(the fake in plugin_runtime_update/test_support.rs). Shared helpers:
plugin_integration_test_support.rs. Root tests are `#[ignore]`d `root_*`.
The net admin works in the calling thread's namespace, so those tests run
on a thread with a namespace of its own; the tests that run a control
runtime (threads, worker processes) re-run the test binary for themselves
under `unshare --net --mount` (Go's runPluginIntegrationInIsolatedNetNS,
which Go used for two of them), one at a time; the two crash recovery
tests start an `#[ignore]`d `helper_*` test of the same binary
(`current_exe() --exact <name> --ignored`, with Go's environment variables)
and SIGKILL it.

**Results** (Go: the baseline's test binary; Rust: plain and kfuncs, the
same results):

| Go test | Rust test | Go | Rust |
|---|---|---|---|
| TestPluginNetPolicyProviderLinuxIntegration | plugin_control_net_linux::tests::root_plugin_net_policy_provider_linux_integration | PASS 0.09 | PASS |
| TestPluginNetPolicyTransactionsLinuxIntegration | plugin_control_runtime::integration_linux_tests::root_plugin_net_policy_transactions_linux_integration | PASS 0.06 | PASS |
| TestPluginMultipathRouteLinuxIntegration | plugin_control_net_linux::tests::root_plugin_multipath_route_linux_integration | PASS 0.05 | PASS |
| TestPluginNamespaceTunTapLinuxIntegration | plugin_control_netns_linux::tests::root_plugin_namespace_tuntap_linux_integration | PASS 0.02 | PASS |
| TestPluginNamespaceTunTapCrashRecoveryLinuxIntegration (+HelperProcess) | plugin_control_netns_linux::tests::root_plugin_namespace_tuntap_crash_recovery_linux_integration (+helper_plugin_namespace_tuntap_crash_recovery_process) | PASS 0.08 | PASS |
| TestPluginNetTransactionCrashRecoveryLinuxIntegration (+HelperProcess) | plugin_control_net_journal::linux_tests::root_plugin_net_transaction_crash_recovery_linux_integration (+helper_plugin_net_transaction_crash_recovery_process) | PASS 0.13 | PASS |
| TestPluginWANCoreLinuxIntegration (with shared_ipv4_peer) | plugin_control_runtime::integration_linux_tests::root_plugin_wan_core_linux_integration | PASS 0.52 | PASS |
| TestPluginVToLocalLinuxIntegration | ...::root_plugin_vtolocal_linux_integration | PASS 0.14 | PASS |
| TestPluginLANCoreLinuxIntegration | ...::root_plugin_lan_core_linux_integration | PASS 0.19 | PASS |
| TestPluginActionApplyPersistsAndRepairsLinuxIntegration (3 subtests) | ...::root_plugin_action_apply_persists_and_repairs_{wan_core,vtolocal,lan_core} | PASS 0.44 | PASS |
| TestPluginLANCoreResolvesWANCoreStatusLinuxIntegration | ...::root_plugin_lan_core_resolves_wan_core_status_linux_integration | PASS 0.17 | PASS |
| TestPluginControlNetEnsureVethRejectsMismatchedExistingPeersLinuxIntegration | plugin_control_net_linux::tests::root_plugin_control_net_ensure_veth_rejects_mismatched_existing_peers | PASS 0.04 | PASS |
| TestPluginControlNetEnsureMacvlanLinuxIntegration | ...::root_plugin_control_net_ensure_macvlan | PASS 0.03 | PASS |
| TestPluginControlNetSetGSOLinuxIntegration | ...::root_plugin_control_net_set_gso | PASS 0.03 | PASS |
| TestPluginControlNetAddrReplaceIdempotentLinuxIntegration | ...::root_plugin_control_net_addr_replace_idempotent | PASS 0.32 | PASS |
| TestPluginControlNetOwnedLinkMACLinuxIntegration | plugin_control_net_linux::tests::root_owned_link_mac_is_stable (3c) | PASS 0.12 (with /run/udev visible: hangs in `udevadm trigger --settle`, killed after 749 s) | PASS |
| TestPluginNetRecoveryInterfaceFaultsLinuxIntegration | plugin_control_net_journal::linux_tests::root_plugin_net_recovery_interface_faults (3c) | PASS 0.76 | PASS |
| TestPluginIPv6AssignmentPlanLinuxIntegration | ipv6_assignment_runtime_linux::tests::root_plugin_ipv6_assignment_plan_linux_integration | PASS 0.09 | PASS |
| TestNativePluginLocalCallsMatchHost | plugin_native_engine::tests::linux::native_plugin_local_{crypto,link,l2_udp}_calls_match_host (3c) | PASS 0.38 | PASS |
| TestNativePluginLocalL2FramesMatchHost | ...::root_native_plugin_local_l2_frames_match_host (3c) | PASS 0.56 | PASS |
| TestPluginHostIsolationBrokersTypedServiceDiscoveryAndCall | plugin_services::tests::host_isolation_brokers_typed_service_discovery_and_call | PASS 0.02 | PASS |
| TestPluginHostIsolationLoadsRelativeControlModulesInMainAndWorker | plugin_control_runtime::tests::host_isolation_loads_relative_control_modules_in_main_and_worker (3c, now with Go's manifest) | PASS 0.04 | PASS |
| TestPluginResourceAPIAllowsPrivilegedLabRuntimeApplyByDefault | api::plugin_tests::plugin_resource_api_allows_privileged_lab_runtime_apply_by_default | PASS 0.15 | PASS |
| TestPluginActionAPIAllowsPrivilegedLabRuntimeApplyByDefault | api::plugin_tests::plugin_action_api_allows_privileged_lab_runtime_apply_by_default | PASS 0.02 | PASS |
| TestPluginActionRuntimeApplyReportsError | api::plugin_tests::plugin_action_runtime_apply_reports_error | PASS 0.02 | PASS |
| TestPluginRuntimeApplyStatusPreservesAppliedRevision | api::plugin_tests::plugin_runtime_apply_status_preserves_applied_revision | PASS 0.04 | PASS |
| TestApplyPluginActionRuntimeUpdateRuntimeApplyMarksRuntimeError | plugin_runtime_update::tests::apply_plugin_action_runtime_update_runtime_apply_marks_runtime_error | PASS 0.03 | PASS |
| TestPluginGojaControlResourceSetApplyUsesProcessApplierWhenHandlerMissing | plugin_runtime_update::tests::control_resource_set_apply_uses_process_applier_when_handler_missing | PASS 0.04 | PASS |
| TestPluginGojaControlPluginResourceSetUsesProcessApplierChain | plugin_runtime_update::tests::control_plugin_resource_set_uses_process_applier_chain | PASS 0.04 | PASS |
| TestPluginEgressNATPlanAppearsInEffectiveEgressNATItems | plugin_runtime::bundled_tests::plugin_egress_nat_plan_appears_in_effective_egress_nat_items | PASS 0.04 | PASS (also Windows) |
| TestPluginEgressNATPlanRequiresActivePluginAndNoOverlap | plugin_runtime::bundled_tests::plugin_egress_nat_plan_requires_active_plugin_and_no_overlap | PASS 0.03 | PASS (also Windows) |
| TestBundledLANCoreApplyNetworkCreatesBridgeAndEgressPlan | plugin_runtime::bundled_tests::bundled_lan_core_apply_network_creates_bridge_and_egress_plan | PASS 0.07 | PASS |
| TestBackgroundReconcilePassDefersToAPIMutation | plugin_mutation_gate::tests::background_reconcile_pass_defers_to_api_mutation (now with the pass that runs) | PASS 0.05 | PASS |

No Go test failed, no Rust port failed before or after (the first run of
every port passed), so 4c has no Rust behaviour fix. The suites of the
final tree: box root tests of the touched modules 28 of 28 (plain and
kfuncs), box unit suite 1826 (plain) and 1834 (kfuncs) passed, Windows
`riir_test -p veer-app` green plain and kfuncs (library 1377 passed). Go's
first run hung in TestPluginControlNetOwnedLinkMACLinuxIntegration
(`udevadm trigger --settle` on a device of the private namespace, killed
after 749 s); with /run/udev masked it passes.

The coordinator rebuilt every input from the tree and reran every run on
the box: Go 33 of 33, Rust root 28 of 28 (plain and kfuncs), the same
results. One plain unit run failed
userspace_binding::tests::rule_binding_reports_degraded_tcp_udp_listener
(3b-8, seen once before): the TCP port it had just found free was taken a
moment later (`bind: address already in use` on both listeners) by a
child another test forked, which holds a copy of the reserving socket
until it execs, or as another test's ephemeral port. Go runs these tests
one at a time. The test now reserves another port when the TCP listener
fails; the rebuilt binaries passed the whole unit suite plain (1826) and
kfuncs (1834).

**Changes besides the tests.**
- A seam for Go's `pm.kernelRuntime.(pluginRuntimeDataApplier)` and
  `pm.pluginRuntime.(pluginRuntimeDataApplier)`:
  `KernelRuleRuntime::as_plugin_runtime_data_applier` and
  `PluginDataplaneRuntime::as_plugin_runtime_data_applier` (default None;
  no production runtime is an applier, none was in Go), which
  `kernel_and_dataplane_appliers` now consults. It unblocked the four API
  cases 3c-3 left and three more plugin_runtime_test.go cases that used
  the same fake (TestApplyPluginActionRuntimeUpdateRuntimeApplyMarksRuntimeError,
  TestPluginGojaControlResourceSetApplyUsesProcessApplierWhenHandlerMissing,
  TestPluginGojaControlPluginResourceSetUsesProcessApplierChain).
- Tests no longer leave directories under TMPDIR: procmgr_ipc and
  userspace_hotrestart use removed directories; the managed process tests'
  lock guard removes the shared `veer-plugin-processes-<euid>` root when it
  is empty; the test TempDir also removes the `<dir>.veer-state` its
  plugins directory gets; the API corpus's plugins profile removes the
  applied catalog snapshot. Box unit suite and Windows suite: TMPDIR empty
  afterwards (before: 10 entries on the box, 3 on Windows).
- TestPluginHostIsolationLoadsRelativeControlModulesInMainAndWorker's port
  uses Go's manifest (a lab plugin `isolated_modules`).

**Not ported, and what no longer applies.** Every check of the Go tests is
kept, with these differences of harness: the Rust OwnedLinkMAC port reads
`addr_assign_type` from a sysfs mounted in a child of the test's namespace
and does not trigger udev (udev does not see a private namespace); Go's
subtests of TestPluginActionApplyPersistsAndRepairsLinuxIntegration are
three Rust tests; WAN core's `shared_ipv4_peer` subtest runs after the main
part in the same test, as Go's ran. The two plugin_host_test.go tests no
longer test a separate isolated host: production plugins are native and
reach the host through its method dispatch, which the test JS engine uses
too (Go's `isolatedPluginsTestConfig` is already the plain test config);
both run through the test engine. Nothing else was dropped.

**Rerun.** On the development host:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
PLUGIN_ITEST_ARTIFACTS=<release.sh clone> PLUGIN_ITEST_ECHO=<libnative_echo.so> \
  bash crates/veer-app/tests/gocompat/plugin_integration_build.sh <out>
```

Copy `<out>/tree.tgz`, one binary `.gz` at a time (`app.test`,
`veer-app-plain`, `veer-app-kfuncs`; about 60 and 190 MB unpacked) and
`plugin_integration_run.sh` with `netns_wrap.sh` (§10) to /dev/shm on the
test host, unpack, then as root:

```sh
sh plugin_integration_run.sh <tree> go <app.test> <out>          # the Go originals
sh plugin_integration_run.sh <tree> rust-root <veer-app> <out>   # the Rust root tests of 4c's modules
sh plugin_integration_run.sh <tree> rust-unit <veer-app> <out>   # the whole Rust unit suite
```

`PLUGIN_ITEST_FILTER` selects tests (a Go `-test.run` pattern or libtest
filters, `--nocapture --exact <name>` for one). Go and the Rust root tests
take under a minute each, the unit suite about 400 s. Delete the binaries,
tree and output afterwards.

## 7. 4d: the kernel plugin pipeline tests (2026-11-30)

**Setup.** The Go originals ran from a `go test -c ./internal/app` binary of
riir-go-baseline with their gates set (`FORWARD_RUN_PLUGIN_PIPELINE_TEST`,
`VEER_RUN_XDP_PLUGIN_TESTS`, `VEER_RUN_NETFILTER_PLUGIN_TEST`,
`FORWARD_RUN_PLUGIN_INTEGRATION_TEST`, and `VEER_RUN_XDP_PLUGIN_BENCH` for
the benchmark), the Rust ports from the veer-app library test binary (x86_64
musl, debug, plain and `--features veer_kfuncs`, `--ignored --test-threads=1`),
on the test box (Debian 12, 6.12.117 cloud kernel) with the same inputs:
plugins/packet_observer with its x86_64 libraries and the gnu plugin worker
from the 4a release clone, plugins/include, and clang-18 and llvm-strip-19
as `clang` and `llvm-strip` on PATH (both sides compile their test objects
at run time; the box's plain clang is 14). Every run is one private network
and mount namespace (`plugin_pipeline_run.sh`, 4c's wrapper: /run/netns on a
tmpfs for the topologies' named namespaces, sysfs, cgroup2 and bpffs mounted
again, /run/udev masked, TMPDIR and the kernel metadata directory fresh and
listed afterwards). `VEER_TEST_REQUIRE_CLANG=1` turns a test's clang skip
into a failure and the root run prints every `skipped:` line, so neither
side passes by skipping. The host's links, default route, rules and named
namespaces were the same before and after every run.

**Where the ports live.** The 15 TC pipeline tests in
kernel_plugin_pipeline_linux/tests/root.rs, with Go's plugin writers (the
control scripts run on the test JS engine, as Go's did; the C sources are
Go's). The part of dataplane_perf_linux_test.go they use is
dataplane_perf_test_support.rs (cfg(test), Linux): the topology (two named
namespaces, veth pairs, IPv4 forwarding on and restored, Go's names, the
cleanup on drop), the IPv4 and IPv6 neighbour seeding, the ping and
forwarding helpers, and the socket helpers Go ran as processes under `ip
netns exec` (the full-NAT probe's TCP backend and client, the IPv6 probe,
the perf echo backend and steady client): here they are threads that
entered the named namespace, where their sockets live. The XDP cases (chain
hot update, orphan recovery after SIGKILL, hot-restart handoff, ordered
XDP->TC chain, detach ownership, the benchmark) are in
kernel_plugin_xdp_linux/tests/root.rs, the TC fallback and TC egress cases
in kernel_plugin_xdp_tc_fallback_linux/tests/root.rs; the netfilter cases
stay in plugin_dataplane_linux/tests.rs and the map handoff and sync/pin
cases where 3c put them. Go's helper processes (`TestKernelXDPPluginCrashHelper`
and the three handoff helpers) are `#[ignore]`d `helper_*` tests that the
parent runs as `current_exe() --exact <name> --ignored` with Go's
environment variables (the root run leaves them out with `--skip helper_`).

**Results** (Go: the first of two runs, 34 of 34 both times, seconds as Go
prints them; Rust: two root runs per variant, about 120 s
for all 40 tests each; the first run of every port
passed, and every run after it):

| Go test | Rust test | Go | Rust plain / kfuncs |
|---|---|---|---|
| TestKernelPluginPipelineRuntimeChainsPreForwardPlugin | kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_chains_pre_forward_plugin | PASS 5.47 | PASS / PASS |
| ...PreservesDeclaredMapAcrossObjectUpgrade | ...::root_kernel_plugin_pipeline_runtime_preserves_declared_map_across_object_upgrade | PASS 4.67 | PASS / PASS |
| ...MigratesStateMapAndRollsBackToPreservedSource | ...::root_kernel_plugin_pipeline_runtime_migrates_state_map_and_rolls_back_to_preserved_source | PASS 5.81 | PASS / PASS |
| ...IPv6PostApplyForwardsTraffic | ...::root_kernel_plugin_pipeline_runtime_ipv6_post_apply_forwards_traffic | PASS 4.99 | PASS / PASS |
| ...PacketMetadataAcrossPluginsDualStack | ...::root_kernel_plugin_pipeline_runtime_packet_metadata_across_plugins_dual_stack | PASS 5.04 | PASS / PASS |
| ...AttachesExplicitInterfaceWithoutRules | ...::root_kernel_plugin_pipeline_runtime_attaches_explicit_interface_without_rules | PASS 4.47 | PASS / PASS |
| ...AttachesExplicitEgressInterfaceWithoutRules | ...::root_kernel_plugin_pipeline_runtime_attaches_explicit_egress_interface_without_rules | PASS 4.21 | PASS / PASS |
| ...ReconcilePluginsBootstrapsExplicitInterfaceWithoutRules | ...::root_kernel_plugin_pipeline_runtime_reconcile_plugins_bootstraps_explicit_interface_without_rules | PASS 4.59 | PASS / PASS |
| ...NoRulePostLookupPluginAttachesWithCoreDisabled | ...::root_kernel_plugin_pipeline_runtime_no_rule_post_lookup_plugin_attaches_with_core_disabled | PASS 4.41 | PASS / PASS |
| ...NoRulePreCorePluginCanDropTraffic | ...::root_kernel_plugin_pipeline_runtime_no_rule_pre_core_plugin_can_drop_traffic | PASS 6.37 | PASS / PASS |
| ...ScopesHooksPerInterface | ...::root_kernel_plugin_pipeline_runtime_scopes_hooks_per_interface | PASS 6.50 | PASS / PASS |
| ...NoRulePreCorePluginCanRedirectBetweenInterfaces | ...::root_kernel_plugin_pipeline_runtime_no_rule_pre_core_plugin_can_redirect_between_interfaces | PASS 6.42 | PASS / PASS |
| ...ChainsPostLookupPlugin | ...::root_kernel_plugin_pipeline_runtime_chains_post_lookup_plugin | PASS 4.54 | PASS / PASS |
| ...ChainsPostReplyPlugin | ...::root_kernel_plugin_pipeline_runtime_chains_post_reply_plugin | PASS 4.44 | PASS / PASS |
| ...PersistsReplyFlowSnapshotState (transparent, full-nat) | ...::root_kernel_plugin_pipeline_runtime_persists_reply_flow_snapshot_state (both cases in turn) | PASS 21.13 (10.59, 10.54) | PASS / PASS |
| TestKernelXDPPluginTCEgressAttachesOnBoundInterfaces (tcx, cls_bpf) | kernel_plugin_xdp_tc_fallback_linux::tests::root::root_kernel_xdp_plugin_tc_egress_attaches_on_bound_interfaces | PASS 1.37 | PASS / PASS |
| TestKernelXDPPluginTCEgressBesideNativeXDP | ...::root_kernel_xdp_plugin_tc_egress_beside_native_xdp | PASS 0.29 | PASS / PASS |
| TestKernelXDPPluginTCEgressHotRestartHandsOffInPlace (tcx, cls_bpf; +HandoffHelper) | ...::root_kernel_xdp_plugin_tc_egress_hot_restart_hands_off_in_place (+helper_kernel_xdp_plugin_tc_egress_handoff) | PASS 0.69 | PASS / PASS |
| TestKernelXDPPluginTCFallbackRunsAheadOfCore (tcx, cls_bpf) | ...::root_kernel_xdp_plugin_tc_fallback_runs_ahead_of_core (3c-9, finished) | PASS 1.37 | PASS / PASS |
| TestKernelXDPPluginTCFallbackHotRestartHandsOffInPlace (tcx, cls_bpf; +HandoffHelper) | ...::root_kernel_xdp_plugin_tc_fallback_hot_restart_hands_off_in_place (+helper_kernel_xdp_plugin_tc_fallback_handoff) | PASS 0.94 | PASS / PASS |
| TestKernelXDPPluginPipelineChainHotUpdateAndConflict | kernel_plugin_xdp_linux::tests::root::root_kernel_xdp_plugin_pipeline_chain_hot_update_and_conflict (3c-9, finished) | PASS 0.48 | PASS / PASS |
| TestKernelXDPPluginPipelineHotRestartHandsOffInPlace (+HandoffHelper) | ...::root_kernel_xdp_plugin_pipeline_hot_restart_hands_off_in_place (+helper_kernel_xdp_plugin_handoff) | PASS 1.50 | PASS / PASS |
| TestKernelXDPPluginPipelineRecoversOrphanAfterSIGKILL (+CrashHelper) | ...::root_kernel_xdp_plugin_pipeline_recovers_orphan_after_sigkill (+helper_kernel_xdp_plugin_crash) | PASS 0.35 | PASS / PASS |
| TestOrderedKernelRuntimeChainsXDPIntoTCPlugin | ...::root_ordered_kernel_runtime_chains_xdp_into_tc_plugin | PASS 4.52 | PASS / PASS |
| TestPluginXDPDetachOwnershipLinuxIntegration | ...::root_plugin_xdp_detach_ownership_linux_integration | PASS 0.22 | PASS / PASS |
| TestPinKernelHotRestartTailCallsKeepsChainAfterLastFD | kernel_plugin_xdp_linux::tests::root_pin_kernel_hot_restart_tail_calls_keeps_chain_after_last_fd (3c) | PASS 0.10 | PASS / PASS |
| TestSyncKernelPluginConfigsWriteBankBeforeHeader | kernel_plugin_xdp_linux::tests::root_sync_kernel_plugin_configs_write_bank_before_header (3c) | PASS 0.00 | PASS / PASS |
| TestKernelNetfilterPluginPipelineIntegration | plugin_dataplane_linux::tests::root_kernel_netfilter_plugin_pipeline_integration (3c, finished) | PASS 5.97 | PASS / PASS |
| TestKernelNetfilterPluginPriorityIntegration | ...::root_kernel_netfilter_plugin_priority_integration (3c) | PASS 3.29 | PASS / PASS |
| TestKernelNetfilterPluginNamespaceRecreateIntegration | ...::root_kernel_netfilter_plugin_namespace_recreate_integration (3c) | PASS 0.16 | PASS / PASS |
| TestKernelNetfilterPluginInitialMissingNamespaceRecoversIntegration | ...::root_kernel_netfilter_plugin_initial_missing_namespace_recovers_integration (3c) | PASS 0.14 | PASS / PASS |
| TestPluginMapHandoffKeepsPreservedMaps, ...SkipsMapsThatDoNotMatchTheirRecord, ...NeedsHotRestart | plugin_map_handoff_linux::tests::root_plugin_map_handoff_{keeps_preserved_maps,skips_maps_that_do_not_match_their_record,needs_hot_restart} (3c) | PASS 0.00 each | PASS / PASS |
| BenchmarkKernelXDPPluginChain | kernel_plugin_xdp_linux::tests::root::root_benchmark_kernel_xdp_plugin_chain (a timing test) | ns/op: plain 29.0; dispatcher with 0, 1, 2, 4, 8 hooks 33.3, 68.2, 94.1, 145.0, 249.4 | PASS / PASS; kernel ns/op plain 27 / 27, dispatcher with 0, 1, 2, 4, 8 hooks 33, 70, 97, 153, 274 / 32, 66, 91, 140, 241 (the same dispatcher object: the box's run-to-run spread) |

The root run also passed the other root tests of the touched modules (the
four 3c pipeline map and rebuild cases and
root_plugin_dataplane_runtime_attaches_tc_observe_plugin): 40 tests. No Go
test failed and no Rust port failed, so 4d has no Rust behaviour fix. The
whole unit suite on the box passed plain (1826) and kfuncs (1834), TMPDIR
empty afterwards (a first run lacked the bundled plugins in the tree and
failed the two lan_core bundled-tree cases; the tree now has 4c's plugins
too); Windows `riir_test -p veer-app`
green plain and kfuncs (library 1377 passed).

**Checked and finished** (the ports 3c-9 and 3c-10 had made): the netfilter
pipeline case adds Go's nftables output chain in the namespace; the TC
fallback case waits for the dispatcher's plain counter after the drop frame
as Go does; the XDP chain case reads its counters through the runtime's map
controller (Go's `GetPluginMapValue`) and waits as Go's
`waitKernelXDPPluginCounterAdvance` does; the chain and fallback cases put
`VEER_RUNTIME_STATE_DIR` back afterwards (they had left it pointing at a
removed directory) and close their runtimes on failure; the map handoff
case removes its marker directory (the one entry the root run left under
TMPDIR). The XDP-to-TC chain needed no 3c-10 work after all: the ordered
runtime's plugin snapshot and map controller are reached through the
`KernelRuleRuntime` trait, as production code reaches them.

**Changes besides the tests.** `XdpPluginState::attachments_healthy_locked`
is `pub(crate)` (the TC egress case calls it, as Go's did); lib.rs declares
the test-support module.

**Not ported, and what differs.** Every check of the Go tests is kept, with
these differences of harness: the socket helpers are threads in the named
namespaces instead of processes under `ip netns exec`; Go's full-NAT probe
started tcpdump captures it only printed on failure (dropped); Go's subtests
(tcx and cls_bpf, transparent and full-nat) run one after the other in one
Rust test; the probe helpers drive TCP only (all these tests probe TCP);
BenchmarkKernelXDPPluginChain is a timing test with a fixed repeat count
(`VEER_XDP_PLUGIN_BENCH_REPEAT`, default 1000000) that prints the kernel's
ns/op per case instead of Go's adaptive b.N. TestKernelNetfilterPluginPerformance
belongs to the perf group and is not ported.

**Coordinator rerun** (same day, every input rebuilt from the tree with
`plugin_pipeline_build.sh`; the Rust binaries byte-identical in size to the
agent's): the 34 Go originals pass and the benchmark gives the same ns/op
within 2 %; the 40 Rust root tests pass plain and kfuncs, no test skipped;
the whole unit suite passes plain (1826) and kfuncs (1834), run through 4c's
`plugin_integration_run.sh` over 4c's tree (`VEER_TEST_NATIVE_ECHO` and
`VEER_REQUIRE_NATIVE_PLUGINS=1` set, so no native-plugin case skips).
TMPDIR empty after every run; the host's links, default route, rules and
named namespaces the same before and after. Windows `riir_test -p
veer-app` green plain and kfuncs (library 1377).

**Rerun.** On the development host:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
PLUGIN_PIPELINE_ARTIFACTS=<release.sh clone> \
  bash crates/veer-app/tests/gocompat/plugin_pipeline_build.sh <out>
```

Copy `<out>/tree.tgz`, one binary `.gz` at a time (`app.test`,
`veer-app-plain`, `veer-app-kfuncs`; about 60 and 190 MB unpacked; the root
disk has room for one, /dev/shm does not) and `plugin_pipeline_run.sh` with
`netns_wrap.sh` (§10) to the test host, unpack, then as root:

```sh
sh plugin_pipeline_run.sh <tree> go <app.test> <out>          # the Go originals
sh plugin_pipeline_run.sh <tree> go-bench <app.test> <out>    # BenchmarkKernelXDPPluginChain
sh plugin_pipeline_run.sh <tree> rust-root <veer-app> <out>   # the Rust root tests of 4d's modules
sh plugin_pipeline_run.sh <tree> rust-unit <veer-app> <out>   # the whole Rust unit suite
```

`PLUGIN_PIPELINE_FILTER` selects tests (a Go `-test.run` pattern or libtest
filters, `--exact <name>` for one). Go and the Rust root tests take about
two minutes each (a topology case about 5 s), the unit suite about 400 s.
Delete the binaries, tree and output afterwards.

## 8. 4e: the core dataplane tests (2026-11-30)

**Setup.** The Go originals ran from a `go test -c ./internal/app` binary of
riir-go-baseline with their gates set (`FORWARD_RUN_EGRESS_NAT_TEST`,
`FORWARD_RUN_TC_RULE_MUTATION_TEST`, `FORWARD_RUN_KERNEL_LOAD_SMOKE`,
`FORWARD_RUN_PLUGIN_DATAPLANE_TEST`), the Rust ports from the veer-app library
test binary (x86_64 musl, debug, plain and `--features veer_kfuncs`,
`--ignored --test-threads=1`), on the test box (Debian 12, 6.12.117 cloud
kernel) with the same inputs: the eBPF objects of riir-go-baseline (this
checkout's, byte-identical), plugins/packet_observer with its x86_64
libraries and the gnu plugin worker from the 4a release clone, the
pppoe_client sources, plugins/include, and clang-18 and llvm-strip-19 as
`clang` and `llvm-strip`. Every run is one private network and mount
namespace (`core_dataplane_run.sh`, 4d's wrapper), with
`VEER_TEST_REQUIRE_CLANG=1` and every `skipped:` line (Go: `--- SKIP`)
listed; none was. The host's links, default route, rules and named
namespaces were the same before and after every run.

**Where the ports live.** The flow cache cases in
kernel_tc_flow_cache_linux/root_tests.rs (with Go's `openIPv4TCPFlowCounter`,
`flowFastTCPRecords` and `moveEgressNATUplinkIntoBridge`), the egress NAT
cases (and the transparent proxy one) in egress_nat/integration_linux_tests.rs,
the hairpin case in kernel_hairpin_linux/integration_tests.rs, the direct TC
cases in plugin_dataplane_reconcile_linux/tests.rs, the PPPoE MSS clamp in
plugin_control_l2_linux/pppoe_mss_tests.rs (it needs the module's L2 control
socket), the others in the tests of the module that owns the code. Shared
helpers: core_dataplane_test_support.rs (Go's egress NAT topology and
neighbour seeding, its backend and client helpers for TCP, the TCP stream and
UDP, the probe and the TCP stream of the flow cache tests, the rule mutation
steady client and fdinfo parser) and dataplane_perf_test_support.rs (4d's
topology and probes; 4d's TC runtime wrapper and packet_observer helpers
moved there from its root tests so both groups use them). Go's socket helper
processes are threads in the named namespaces, as in 4d; they keep Go's
absolute 10 s deadlines.

**Results** (Go: the first run, seconds as Go prints them; Rust: plain and
kfuncs):

| Go test | Rust test | Go | Rust before / after |
|---|---|---|---|
| TestTCFlowCacheServesOnlyMatchingPackets (23 cases) | kernel_tc_flow_cache_linux::root_tests::root_tc_flow_cache_serves_only_matching_packets | PASS 0.31 | PASS / PASS |
| TestTCFlowCacheV6ServesOnlyMatchingPackets (8 cases) | ...::root_tests::root_tc_flow_cache_v6_serves_only_matching_packets | PASS 0.37 | PASS / PASS |
| TestEgressNATTCFlowCacheServesEstablishedTCP (symmetric, full cone, each with a bridged uplink) | ...::root_tests::root_egress_nat_tc_flow_cache_serves_established_tcp | PASS 42.71 | PASS / PASS |
| TestEgressNATTCFlowCacheSkipsPluginHookedInterface | ...::root_tests::root_egress_nat_tc_flow_cache_skips_plugin_hooked_interface | PASS 10.96 | PASS / PASS |
| TestPortForwardTCFlowCacheServesEstablishedTCP (fullnat, transparent) | ...::root_tests::root_port_forward_tc_flow_cache_serves_established_tcp | PASS 15.18 | PASS / PASS |
| TestEgressNATTCFlowCacheYieldsToHookAddedMidStream (scoped, global, scoped-cls_bpf) | ...::root_tests::root_egress_nat_tc_flow_cache_yields_to_hook_added_mid_stream | PASS 42.24 | PASS / PASS |
| TestTCReplyDispatchIgnoresFlowEntryOfAnotherFlow | kernel_tc_flow_cache_linux::tests::root_tc_reply_dispatch_ignores_flow_entry_of_another_flow (3b, complete) | PASS 0.20 | PASS / PASS |
| TestTCLaterFragmentsFollowTheirFirstFragment | kernel_tc_fragment_linux::tests::root_tc_later_fragments_follow_their_first_fragment | PASS 0.20 | PASS / PASS |
| TestKernelMapLayoutCopyCopiesThenCatchesUp | kernel_runtime_map_layout_copy_linux::tests::root_kernel_map_layout_copy_copies_then_catches_up | PASS 0.00 | PASS / PASS |
| TestPlanLayoutCopiesMovesListedPrefixesOutOfReplacements | hot_restart_check::tests::root_plan_layout_copies_moves_listed_prefixes_out_of_replacements (3b, checked) | PASS 0.00 | PASS / PASS |
| TestHotRestartEngineCheckLiveListedValueGrowthIsCopied | hot_restart_check::tests::root_hot_restart_engine_check_live_listed_value_growth_is_copied (3b, complete) | PASS 0.00 | PASS / PASS |
| TestLoadEmbeddedKernelCollectionsSmoke (tc, tc-stats, xdp, xdp-stats, xdp-plugin-dispatcher) | kernel_runtime_linux::tests::root_load_embedded_kernel_collections_smoke (the 3b smoke loads were tc and xdp only) | PASS 8.82 | PASS / PASS |
| TestKernelTCHairpinReachesForwardFromGuest (transparent, fullnat) | kernel_hairpin_linux::integration_tests::root_kernel_tc_hairpin_reaches_forward_from_guest | FAIL, 0 of 4 runs (2 of 8 subtest runs passed) | FAIL the same way, plain and kfuncs: 1 of 7 runs (5 of 11 subtest runs passed); 4 of 4 with the bridge MAC pinned |
| TestEgressNATTCLeavesTransparentProxyRepliesToTheHost | egress_nat::integration_linux_tests::root_egress_nat_tc_leaves_transparent_proxy_replies_to_the_host | PASS 4.63 | PASS / PASS |
| TestEgressNATTCActiveTCPRefreshesBothFlowEntries | ...::root_egress_nat_tc_active_tcp_refreshes_both_flow_entries | PASS 10.51 | PASS / PASS |
| TestEgressNATTCFullConeSYNRetryKeepsNATPort | ...::root_egress_nat_tc_full_cone_syn_retry_keeps_nat_port | PASS 6.83 | PASS / PASS |
| TestEgressNATTCNextHopCacheFollowsNeighbourChange (symmetric, full cone) | ...::root_egress_nat_tc_next_hop_cache_follows_neighbour_change | PASS 21.30 | PASS / PASS |
| TestBridgeNeighborKeepaliveKeepsGuestsLearned | kernel_bridge_neighbor_keepalive_linux::tests::root_bridge_neighbor_keepalive_keeps_guests_learned | PASS 27.32 | PASS / PASS |
| TestXDPGenericOffloadTargetsFindPeerInItsNamespace | kernel_runtime_xdp_linux::tests::root_xdp_generic_offload_targets_find_the_peer_in_its_namespace (3b, complete) | PASS 0.06 | PASS / PASS |
| TestKernelFlowPrunePreservesRefreshAfterScanStart (18 cases) | kernel_runtime_stats_linux::tests::root_kernel_flow_prune_preserves_refresh_after_scan_start | PASS 0.00 | PASS / PASS |
| TestPurgeKernelFlowsForTargetsScopesTransparentBridgeMemberWithoutDeletingParent, ...ScopesInterfaceAcrossTCBanksAndFamilies, ...HandlesMixedScopedAndFullRevisionTargets, ...DoesNotPairZeroSessionFullNATEntries | kernel_runtime_stats_linux::tests::root_purge_{scopes_transparent_bridge_member_without_deleting_parent,scopes_interface_across_tc_banks_and_families,handles_mixed_scoped_and_full_revision_targets,does_not_pair_zero_session_full_nat_entries} (3b, complete) | PASS 0.00 each | PASS / PASS |
| TestTCRuleMutationMapIDFromFDInfo (6 cases) | core_dataplane_test_support::tests::tc_rule_mutation_map_id_from_fd_info_follows_go (unit suite) | PASS 0.00 | PASS / PASS |
| TestPluginDirectTCIncrementalReconcile (6 subtests) | plugin_dataplane_reconcile_linux::tests::root_plugin_direct_tc_incremental_reconcile | PASS 0.06 | PASS / PASS |
| TestPluginDirectTCCleanupRetainsFailures | plugin_dataplane_reconcile_linux::tests::root_plugin_direct_tc_cleanup_retains_failures (3c's case kept as plugin_dataplane_linux::tests::plugin_direct_tc_retirement_keeps_what_could_not_be_removed) | PASS 0.00 | PASS / PASS |
| TestPluginMapTransactionLinuxRejectsLRUBeforeMutation (LRUHash, LRUCPUHash) | plugin_ebpf_maps_linux::tests::root_plugin_map_transaction_rejects_lru_before_mutation (3c, complete) | PASS 0.00 | PASS / PASS |
| TestBundledPPPoEMSSClampLinux (29 subtests) | plugin_control_l2_linux::pppoe_mss_tests::root_bundled_pppoe_mss_clamp_linux | PASS 0.79 | PASS / PASS |

The Rust ports gave the same result on their first run as on every later
one, and no Rust code changed, so 4e has no Rust behaviour fix (before =
after). The root run also passed the other root tests of the touched
modules (kernel_runtime_linux, kernel_runtime_xdp_linux,
kernel_runtime_stats_linux, plugin_dataplane_linux and 4d's pipeline cases,
whose helpers moved): 96 of 97 plain and kfuncs, the hairpin case the one
failure. The whole unit suite on the box (4c's
`plugin_integration_run.sh rust-unit` over 4c's tree) passed plain (1827)
and kfuncs (1835),
TMPDIR empty after every run; Windows `riir_test -p veer-app` green plain
and kfuncs (library 1377 passed; the new tests are Linux-only).

**The hairpin failure, Go and Rust alike.** Every failing run ends at the
guest's first hairpin connection: `connect: connection refused` from the
host, i.e. the SYN reached the host's stack instead of the second guest. In
the four subtest runs that logged the bridge MAC it failed exactly when the
bridge changed its MAC as the second guest's port
joined: in the wrapper's private namespace the bridge has
`addr_assign_type` 1 and takes its lowest port's MAC, so a port whose random
MAC is lower moves it (about every other subtest), after the test gave the
guest a permanent neighbour entry for its gateway with the old address. The
guest's frames then go to the old bridge MAC, the dataplane (presumably) does not route
them, the bridge delivers them to the host (the old MAC is still its port's
local address), and the host resets the connection. With the bridge's
current MAC set explicitly before the second port joins (`ip link set <br>
address <its MAC>`, `addr_assign_type` 3, a run-only change of the Rust
test, not kept) the Rust test passed 4 of 4 runs, both subtests each; with a
permanent neighbour entry for the second guest instead it still failed 2
of 4 runs, so it is not neighbour resolution. On a host udev normally gives a
new bridge a fixed address (systemd's MACAddressPolicy=persistent), but it
does not see the links of the wrapper's namespace. So this is the test
environment, not a Go or Rust behaviour. Confirmed by the coordinator:
core_dataplane_run.sh now starts bridge_mac_pin.sh (each new bridge's MAC
set explicitly, as udev would), and the test passes 5 of 5 for Go and for
Rust (control without it: Go 2 of 3, Rust 0 of 3); it also explains 4b's two
shared failures (§5). The Rust test stays as Go's.

**Differences of harness** (every check of the Go tests is kept):
- The socket helpers (backend, client, TCP stream, steady client) are
  threads in the named namespaces, as in 4d, with Go's absolute 10 s
  deadlines; the observed peer is returned instead of written to a file.
  Dropped: the tcpdump captures Go's probe printed on failure, and the
  helpers' ICMP and stream-echo modes (no 4e test uses them).
- `openIPv4TCPFlowCounter`: Go read the socket's PACKET_STATISTICS; veer-app
  cannot make that getsockopt without `unsafe`, so the counter reads every
  frame on a thread (32 MiB receive buffer), checks the interface and the
  filter itself, and marks the start and end of the count with a filter
  that takes nothing (a first version stopped up to one poll interval
  late and counted a few frames more than Go's).
- TestPluginDirectTCIncrementalReconcile: Go built its collection from a
  `CollectionSpec` literal; veer-ebpf builds specs from ELF only, so the
  test compiles the same object (an array map `counts`, programs `observe`
  and `alternate` returning 0) with clang. TestPluginDirectTCCleanupRetainsFailures:
  Go checked the maps' descriptors; the Rust test checks that the failed
  generation keeps its collection and the others release theirs (a `Weak`).
- TestLoadEmbeddedKernelCollectionsSmoke: Go's `requireEmbeddedEBPFObjects`
  compares the objects in a source tree with their sources; the Rust objects
  are embedded at build time, so the test only fails on an empty embed.
  TestPlanLayoutCopiesMovesListedPrefixesOutOfReplacements compares the copy's
  source and the capacity sources by layout, not by identity (veer-ebpf's
  `LayoutCopy` does not expose its source).
- TestKernelFlowPrunePreservesRefreshAfterScanStart drives the prune passes
  with Go's fixed clock through the module's prune context (the public
  entry points read the monotonic clock).
- Go's env gates are `#[ignore]`d `root_*` tests; the Go subtests run in
  turn inside one Rust test.

**Changes besides the tests.** None in production code. Test support:
core_dataplane_test_support.rs (new), dataplane_perf_test_support.rs gained
4d's `Tc`, `pipeline_cfg`, `copy_packet_observer_plugin`,
`edit_pipeline_attach`, `set_pipeline_attach_interfaces` (moved from 4d's
root tests, which use them from there) and a public offload helper and
`truncate_if_name`; kernel_tc_flow_cache_linux's `prog_test_support` gained
Go's `flowFastStampForTest`, `monotonicNowNSForTest`, `flowCacheHitsForTest`
and `flowCacheTestFrameV6`.

**Coordinator rerun** (same day, every input rebuilt from the tree with
`core_dataplane_build.sh`; the Rust binaries the same size as the agent's):
Go 28 of 29, the Rust root tests 96 of 97 plain and kfuncs, the one failure
on both sides TestKernelTCHairpinReachesForwardFromGuest with the same
message; the whole unit suite passes plain (1827) and kfuncs (1835) through
4c's runner. TMPDIR empty after every run; the host's links, default route,
rules and named namespaces the same before and after. Windows `riir_test -p
veer-app` green plain and kfuncs (library 1377).

**Rerun.** On the development host:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
CORE_DATAPLANE_ARTIFACTS=<release.sh clone> \
  bash crates/veer-app/tests/gocompat/core_dataplane_build.sh <out>
```

Copy `<out>/tree.tgz`, the binary `.gz` files (`app.test`, `veer-app-plain`,
`veer-app-kfuncs`; unpack one at a time on the root disk) and
`core_dataplane_run.sh` with `netns_wrap.sh` and `bridge_mac_pin.sh` (§10)
to the test host, then as root:

```sh
sh core_dataplane_run.sh <tree> go <app.test> <out>          # the 29 Go originals
sh core_dataplane_run.sh <tree> rust-root <veer-app> <out>   # the Rust root tests of 4e's modules
sh plugin_integration_run.sh <4c tree> rust-unit <veer-app> <out>   # the whole unit suite (4c)
```

`CORE_DATAPLANE_FILTER` selects tests (a Go `-test.run` pattern or libtest
filters), `CORE_DATAPLANE_COUNT` repeats Go tests. Go takes about 4 minutes,
the Rust root run about 6 minutes, the unit suite about 400 s. Delete the binaries,
tree and output afterwards.

## 9. 4f: the firewall plugin program tests (2026-11-30)

**Setup.** The Go originals ran from a `go test -c ./internal/app` binary of
riir-go-baseline (no env gate: they need root and a built
plugins/firewall/firewall.o; the benchmarks `VEER_RUN_XDP_PLUGIN_BENCH=1`
and `-benchtime=1s`, as the release gate), the Rust ports from the veer-app
library test binary (x86_64 musl, debug, plain and `--features
veer_kfuncs`), on the test box (Debian 12, 6.12.117 cloud kernel), both
loading the same object: firewall.o built there once with the plugin's
build.sh (`-mcpu=v1`), clang-18 and llvm-strip-19, under the 720 MB cap,
from this checkout's firewall.bpf.c and plugins/include (byte-identical to
riir-go-baseline's). Every run is one private network and mount namespace
(`firewall_prog_run.sh`, 4e's wrapper), with `VEER_TEST_REQUIRE_CLANG=1`
and every skip listed (none). The benchmark runs add a dummy interface with
a default route through it and IPv4 forwarding on, in the run's namespace,
and name it in `VEER_FIREWALL_BENCH_IFINDEX` (as the release gate's scratch
namespace), so the two reverse-path cases ran on both sides. The host's
links, default route, rules and named namespaces were the same before and
after every run.

**Where the ports live.** crates/veer-app/src/plugin_firewall_prog_linux_tests/:
mod.rs ports plugin_firewall_prog_linux_test.go (the rig over both entry
points, xdp_firewall and tc_firewall, each with freshly loaded maps; Go's key
and frame builders; the verdict, no-config and SYN limit tests, the drop
log's ring buffer included), ext.rs plugin_firewall_prog_ext_linux_test.go
(protocols and catch-all, baseline, sets, new-only, connection tracking
with tc_firewall_egress), bench.rs the two benchmark files. As in Go, the
key builders are the test's own, checked against the literals of
plugins/firewall/src/tests.rs (the plugin crate is not a dependency). The
object is `<VEER_TEST_PLUGINS_DIR, default plugins/>/firewall/firewall.o` as
the plugin build leaves it (Go read it from the repository root); when it
is not built, the tests compile firewall.bpf.c with build.sh's flags, once
per process, through 4d's clang helper (`skipped:` without clang, a failure
under `VEER_TEST_REQUIRE_CLANG=1`).

**Results** (Go: seconds as Go prints them; Rust: plain and kfuncs, the
same results; "before" is the ports' first run, plain):

| Go test | Rust test (plugin_firewall_prog_linux_tests::) | Go | Rust before / after |
|---|---|---|---|
| TestFirewallMapKeysMatchCompiler | firewall_map_keys_match_compiler (unit suite) | PASS 0.00 | PASS / PASS |
| TestFirewallProgramVerdicts (xdp, tc; 30 and 29 cases, 3 L3 cases each) | root_firewall_program_verdicts | PASS 1.20 | PASS / PASS |
| TestFirewallProgramWithoutConfigPasses (xdp, tc) | root_firewall_program_without_config_passes | PASS 1.20 | PASS / PASS |
| TestFirewallProgramSynLimit (xdp, tc) | root_firewall_program_syn_limit | PASS 1.60 | FAIL (the port's IPv6 frame builder, see below) / PASS |
| TestFirewallExtMapKeysMatchCompiler | ext::firewall_ext_map_keys_match_compiler (unit suite) | PASS 0.00 | PASS / PASS |
| TestFirewallProgramProtocolsAndCatchAll (xdp, tc; 14 cases each) | ext::root_firewall_program_protocols_and_catch_all | PASS 1.17 | PASS / PASS |
| TestFirewallProgramBaseline (xdp, tc; 16 cases each) | ext::root_firewall_program_baseline | PASS 1.13 | PASS / PASS |
| TestFirewallProgramSets (xdp, tc; 8 cases each) | ext::root_firewall_program_sets | PASS 1.18 | PASS / PASS |
| TestFirewallProgramNewOnly (xdp, tc) | ext::root_firewall_program_new_only | PASS 1.16 | PASS / PASS |
| TestFirewallProgramConnectionTracking (xdp, tc) | ext::root_firewall_program_connection_tracking | PASS 1.16 | PASS / PASS |
| BenchmarkFirewallProgram (10 cases) | bench::root_benchmark_firewall_program (a timing test) | ns/op: not_loaded 51.2, unprotected_port_v4 50.7, allowed_source_v4 362.7, dropped_source_v4 410.0, trusted_source_v4 243.2, allowed_source_v6 330.2, dropped_source_v6 369.0, vlan_allowed_source_v4 376.1, limited_established_v4 330.0, limited_syn_v4 383.3 | PASS; kernel ns/op (plain run) 48, 48, 342, 396, 233, 313, 349, 351, 324, 400 |
| BenchmarkFirewallProgramStages (20 cases) | bench::root_benchmark_firewall_program_stages (a timing test) | ns/op: base_unprotected_v4 51.8, ct_on_unprotected_v4 50.9, ct_established_v4/v6 172.4/177.2, ct_untracked_drop_v4 267.2, catchall_no_ct_drop_v4 217.5, blocklist_pass_v4/drop_v4/pass_v6 171.8/292.5/136.3, bogon_pass/drop_v4 112.2/241.6, bad_flags_pass_v4 59.7, urpf_strict/loose_pass_v4 211.6/213.1, icmp_allowed/dropped_v4 178.0/230.9, source_set_allowed_v4 299.8, egress_ct_off 38.1, egress_tracked_v4 151.3, egress_untracked_ack_v4 84.4 | PASS; kernel ns/op (plain run) 50, 48, 163/167, 264, 218, 160/291/108, 103/236, 58, 214/208, 172/235, 298, 37, 145, 82 |

Go ran 157 subtests, none failed or skipped. The benchmark numbers are
one run each on the box (Go: wall ns/op over its adaptive b.N; Rust: the
kernel's average over 1000000 repeats), all far under the release gate's
1000 ns limit. Most cases agree within the box's run-to-run spread; the
generated prefixes of the Rust rule set differ from Go's (below), so the
cases that walk those tries are not strictly comparable (the largest gap,
blocklist_pass_v6, 136 / 108, looks up the 1000-prefix blocklist).

The first run of the ports failed one test on both entry points, on the
port's side: Go's `fwIPv6` copies `net.ParseIP(dst).To16()`, so a frame
from an IPv6 source to the IPv4 destination 10.0.0.1 (the SYN limit's /64
cases) carries ::ffff:10.0.0.1; the port's builder copied the 4-byte
address and panicked (`copy_from_slice: source slice length (4) does not
match destination slice length (16)`). The builders now follow Go's `To16`
and `To4` (an IPv6 address in an IPv4 header copies nothing), and the
connection tracking key builder Go's branches; every port passed from then
on. No Rust code under test changed, so 4f has no Rust behaviour fix.

The suites of the final tree, on the box: the 10 ports and the two
benchmark ports pass plain and kfuncs (kernel ns/op of the kfuncs run
within a few percent of the plain run's), the Go originals passed a second
time, veer-ebpf's whole suite passes (36, its kernel tests included), the
root tests of the other modules 4f touched (4d's XDP and pipeline tests,
4e's flow cache and direct TC tests: 37, through core_dataplane_run.sh) pass
plain and kfuncs, and the whole unit suite (4c's runner) passes plain (1829)
and kfuncs (1837), the two key tests the only new ones there. TMPDIR empty
after every run; the host's links, default route, rules and named
namespaces the same before and after. Windows: `riir_test -p veer-app` green
plain and kfuncs (library 1377; the new tests are Linux-only), `riir_test -p
veer-ebpf` green (24).

**Changes besides the tests.**
- veer-ebpf: `RunOptions` gained `context` (cilium's `RunOptions.Context`,
  passed as BPF_PROG_TEST_RUN's ctx_in; nothing is read back, as cilium
  without `ContextOut`), which Go's TC runs use (a struct __sk_buff with
  ingress_ifindex, so a TC run sees lo as its ingress like an XDP run) and
  its XDP runs on a given interface (a struct xdp_md); `sys::prog_test_run`
  takes it. The three struct literals that built `RunOptions` (veer-ebpf's
  `Program::test`, 4d's XDP benchmark, 4e's flow cache test support) say
  `context: None`. A veer-ebpf kernel test, `test_run_passes_the_context`,
  runs a TC and an XDP program that return their context's ingress_ifindex
  (and an unknown interface fails with ENODEV).
- dataplane_perf_test_support: `compile_bpf_object_with_flags`, which
  `compile_bpf_object_from_source` now calls with its flags.

**Differences of harness** (every check of the Go tests is kept):
- Go's subtests (the two entry points, the table cases) run in turn inside
  one Rust test; as with Go's subtests a failed case or entry point does not
  stop the others (the case failures are collected, each entry point runs
  under `catch_unwind`), and the test fails at the end with all of them.
- TestFirewallProgramNewOnly ranges over a Go map (random order); the port
  runs the five cases in a fixed order (they share no state).
- TestFirewallProgramConnectionTracking's two "seen that long ago" cases
  skip on a machine up for less than a day; the port prints that skip as a
  `skipped:` line (Go: `t.Logf`). The box has been up long enough: both ran.
- The benchmarks are timing tests with a fixed repeat
  (`VEER_XDP_PLUGIN_BENCH_REPEAT`, default 1000000, as 4d's) that check
  every verdict and print the kernel's ns/op (and the wall clock's), not
  Go's adaptive b.N. Their rule set is Go's (32 policies, 1534 IPv4 and 90
  IPv6 source prefixes, the trusted sources, the SYN-limited policy, the
  stages' catch-all, ICMP, source-set, blocklist and bogon entries and
  tracked connections), but Go drew the generated prefixes from math/rand
  (seeds 1 and 5), whose sequence is not reproduced: a SplitMix64 with the
  same seeds draws as many of the same lengths at other addresses. The
  blocklist's generated prefixes also skip the stages' probe sources (Go's
  seed happened to miss them; another sequence need not).

**Not ported.** Nothing in scope. Out of scope as planned: the firewall
system, coexistence, integration and perf tests start a daemon (4b's
black-box runner drives them; the perf ones on a test VM), and the plugin's
own unit tests (plugins/firewall/src/tests.rs) are Rust already.

**Coordinator rerun** (same day, every input rebuilt with
`firewall_prog_build.sh`): the 10 Go originals and both Go benchmarks
pass; the Rust ports pass plain and kfuncs (10 of 10, no skip), the two
Rust benchmark ports pass; the other modules 4f touched pass through 4e's
runner (37 of 37 plain and kfuncs); the whole unit suite passes plain
(1829) and kfuncs (1837; 4e's counts plus the two key tests) through 4c's
runner;
veer-ebpf's tests pass with its kernel tests (36). TMPDIR empty after every
run; the host's links, default route, rules and named namespaces the same
before and after. Windows `riir_test -p veer-app` green plain and kfuncs
(library 1377), `riir_test -p veer-ebpf` green (24).

**Rerun.** On the development host:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
CORE_DATAPLANE_ARTIFACTS=<release.sh clone> \
  bash crates/veer-app/tests/gocompat/firewall_prog_build.sh <out>
```

It builds app.test and veer-app-{plain,kfuncs} through 4e's
core_dataplane_build.sh (its tree kept as core-tree.tgz), veer-ebpf-test
(the veer-ebpf library tests) and fw-tree.tgz (go.mod, internal/app/,
plugins/include, the firewall sources). Copy fw-tree.tgz, the binary `.gz`
files (unpack one at a time on the root disk) and `firewall_prog_run.sh`
with `netns_wrap.sh` and `bridge_mac_pin.sh` (§10) to the test host, then
as root:

```sh
sh firewall_prog_run.sh <tree> setup                         # firewall.o with clang-18, capped
sh firewall_prog_run.sh <tree> go <app.test> <out>           # the 10 Go originals
sh firewall_prog_run.sh <tree> go-bench <app.test> <out>     # the two Go benchmarks
sh firewall_prog_run.sh <tree> rust-root <veer-app> <out>    # the 10 Rust ports
sh firewall_prog_run.sh <tree> rust-bench <veer-app> <out>   # the two benchmark ports
sh firewall_prog_run.sh <tree> ebpf <veer-ebpf-test> <out>   # veer-ebpf's tests, kernel tests included
```

`FIREWALL_PROG_FILTER` selects tests, `FIREWALL_PROG_BENCH_COUNT` repeats
the Go benchmarks. Each run takes under a minute (the Go benchmarks about
one). The root tests of the other modules 4f touched run through 4e's
runner over core-tree.tgz: `CORE_DATAPLANE_FILTER="kernel_tc_flow_cache_linux::
plugin_dataplane_reconcile_linux:: kernel_plugin_pipeline_linux::tests::root
kernel_plugin_xdp_linux::tests::root" sh core_dataplane_run.sh <core tree>
rust-root <veer-app> <out>`, and the whole unit suite through 4c's
`plugin_integration_run.sh <4c tree> rust-unit <veer-app> <out>`. Delete
the binaries, trees and output afterwards.

## 10. 4g-1: the release gates on the Rust build (2026-11-30)

**What the gates run now.** `scripts/verify-plugin-release.sh` checks the
Rust build in every profile. The Go tests that call Go internals are
replaced by their Rust ports (§6-§9), run from the veer-app library test
binary by exact libtest name (`--include-ignored --exact
--test-threads=1 --show-output`, root and unit tests alike); the Go tests
that drive a daemon from outside keep their Go originals as a black-box
driver against the Rust `veer` (FORWARD_PERF_BINARY; the PPPoE black box's
VEER_BINARY). The driver is this tree's Go sources (unchanged from
riir-go-baseline) with blackbox_driver.patch applied through go's
`-overlay` (crates/veer-app/tests/gocompat/go_driver_build.sh), so the
checkout is never patched. Gate semantics are kept: a skip fails the gate
(Go's `--- SKIP:`; the Rust tests' `skip:`/`skipped:` lines, which
`--show-output` prints), Go tests must print `--- PASS: <name>` (the two
rule-mutation subtests too), and the Rust names must all exist (`--list`;
libtest passes an `--exact` filter that matches nothing) and the run's
summary must count every one as passed (a test's own log lines can split
libtest's `test <name> ... ok` line, so that line is not used). The perf
ratios and limits are unchanged.

**One wrapper.** Every root run, on CI as on the box, goes through
crates/veer-app/tests/gocompat/netns_wrap.sh: `flock /root/.veer-fw.lock`
(VEER_TEST_LOCK), `unshare --net --mount`, / rprivate, sysfs, cgroup2 and a
fresh bpffs over /sys/fs/bpf mounted again, /run/netns on a tmpfs, a
private bpffs in VEER_TEST_BPFFS, loopback up, the host's links, default
route (gateway masked), rules and named namespaces printed before and
after; options `--pin-bridges` (bridge_mac_pin.sh), `--mask-udev`,
`--scratch` (a fresh TMPDIR whose leftovers are listed), `--state` (a fresh
VEER_RUNTIME_STATE_DIR), `--clang` (clang-18/llvm-strip-19, else clang and
llvm-strip, on PATH). The Rust in-process runs use all of them (as 4c-4f's
runners did), the driver runs `--pin-bridges --clang` (as 4b's). The five
runners (blackbox_run.sh, plugin_integration_run.sh, plugin_pipeline_run.sh,
core_dataplane_run.sh, firewall_prog_run.sh) and the two phase 3 harnesses
(api_core_netns.sh, startup_existing_install.sh) call it instead of their
own copies; their commands and variables are unchanged (netns_wrap.sh and
bridge_mac_pin.sh must sit next to them). The phase 3 harnesses now see
their namespace's /sys/class/net and pin new bridges' MACs (the leftover of
§4): the API corpus still matches Go and the startup harness passes (below).

**Inputs.** On CI the gate builds everything: `scripts/build-all-ebpf.sh`
(core and plugin eBPF objects, native plugins, the worker veer embeds),
`cargo test --no-run --lib -p veer-app` and `-p veer-netservice` (paths from
cargo's JSON messages), `cargo build --release -p veer` with
`CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`
(the release code without the 14-minute LTO link; release.yml checks the
shipped profile), `cargo build --release -p veer-plugin-example-echo`
(CARGO_TARGET_DIR honoured, the leftover of §4) and the Go driver. A host
without cargo or a recent Go passes Linux builds instead:
`VEER_GATE_APP_TEST`, `VEER_GATE_NETSERVICE_TEST`, `VEER_GATE_VEER`,
`VEER_GATE_GO_DRIVER`, `VEER_GATE_NATIVE_ECHO`, `VEER_GATE_PLUGIN_WORKER`
(default internal/app/pluginworker/<triple>/veer-plugin-worker) and
`VEER_GATE_PREBUILT=1` (the tree holds the built objects and libraries).
verify-vpn-cores.sh takes `VEER_VPN_APP_TEST`, `VEER_VPN_TEST_BINARY` (the
driver) and `FORWARD_PERF_BINARY`; verify-service-platform.sh defaults to
`VEER_PLATFORM_TEST_FORMAT=rust` and builds the veer-app test binary when
`VEER_PLATFORM_TEST_BINARY` is not given.

**Gate by gate** (Go before -> Rust now):

| Profile / job | Go before | Rust now |
|---|---|---|
| portable | `go mod verify`, `go mod tidy -diff`; `cargo test --workspace` before the eBPF build; `go build` of the conformance veer; `go test ./...`, `go test -race ./...`, `go vet ./...`; Node, Playwright, tsc; SDK contract, package, scaffolds and plugin conformance with the Go veer; govulncheck; seven Go fuzz targets; the job's staticcheck | `go mod verify`; build-all-ebpf.sh, then `cargo test --locked --workspace` (VEER_REQUIRE_NATIVE_PLUGINS=1 on Linux, as Go's go test); `cargo clippy --workspace --all-targets -- -D clippy::correctness`; `cargo audit`; `cargo build -p veer` as the conformance veer; go_driver_build.sh `vet` (go vet and go test -c of the patched driver); Node, Playwright (a static server with mocked answers: no daemon), tsc, SDK contract, package, scaffolds, conformance and package round trip unchanged on the Rust veer |
| core-dataplane | Go test binary: 23 bundled-plugin tests, 32 core tests | 22 Rust tests (§6, §7, §8, §9) and TestFirewallPluginLinuxIntegration (driver); 17 Rust tests (TestKernelPreparersRejectPortTruncation is its TC and XDP halves) and the 16 core tests that start a daemon (driver) |
| privileged | Go test binary: the 79-test pattern under systemd-run with Delegate=yes; netservice test under `unshare --net`; 5 PPPoE black-box variants and 8 firewall system tests against a `go build` veer | 81 Rust tests for the 77 in-process ones (TestNativePluginLocalCallsMatchHost and TestPluginActionApplyPersistsAndRepairsLinuxIntegration are three each), the 2 LAN core egress NAT tests (driver); the veer-netservice port (VEER_RUN_NETSERVICE_PRIVILEGED_TESTS=1); the 5 PPPoE variants (VEER_PPPOE_BLACKBOX_SYSTEMD=0) and the 8 firewall tests (driver) against the Rust veer; all in the wrapper (no systemd-run: its unit would leave the namespace) |
| flow-churn | Go test binary: the 20-test pattern, TestDaemonChurnSoak (10/10) | 18 Rust tests (unit and root), the 2 rule-mutation tests with their two required subtests and TestDaemonChurnSoak (driver, the patch skips the goroutine sample) |
| stability | `go test` TestDataplanePluginPipelineStability (a Go veer it builds) | the driver against the Rust veer, same profile (≥120 s) |
| performance | TestDataplanePerfMatrix pairs (Go veer), BenchmarkKernelXDPPluginChain and BenchmarkFirewallProgram(Stages) (`-count=3`), TestKernelNetfilterPluginPerformance, the firewall throughput and floods (Go veer) | the TC pairs and firewall throughput/floods through the driver against the Rust veer; the XDP and firewall benchmark ports three times each (the kernel's ns/op, same limits), the firewall stages in a namespace with fwbench0; the netfilter port; `VEER_PLUGIN_RELEASE_PERF_PARTS` selects parts |
| wireguard (new) | platform-runtime: `go test -run TestVPNWireGuardLinuxIntegration` | the driver against the Rust veer (VEER_RUN_WIREGUARD_TESTS=1) |
| verify-vpn-cores.sh | a Go test binary: TestPluginManagedProcess.*, TestPluginBinary.*, the VPN tests (daemon: FORWARD_PERF_BINARY if set, else a Go build), the delegated-cgroup limits test | the Rust managed-process, hand-off, binary-store ports (real_cores included) and the rollback port in the wrapper; the 3 VPN daemon tests (driver, Rust veer); `plugin_control_process::tests::full_resource_limits` under systemd-run, its pass and no skip checked |
| verify-service-platform.sh | `go test -c ./internal/app` by default | the veer-app test binary by default (`VEER_PLATFORM_TEST_FORMAT=go` keeps the Go one) |
| platform-runtime unit step | `go test ./internal/app ./internal/kernelcap ./internal/tproxysetup` | `cargo test -p veer-app -p veer-sys` |

**New Rust tests** (ports the gates needed that no group had made):
`plugin_dataplane_linux::tests::root_kernel_netfilter_plugin_performance`
(TestKernelNetfilterPluginPerformance, the performance profile; 4d had left
it to the perf group), `kernel_runtime_linux::tests::root_vpn_multi_exit_tc_attachment_rollback`
(TestVPNMultiExitTCAttachmentRollback, matched by verify-vpn-cores.sh's
`TestVPNMultiExit.*`; Go re-ran itself under `unshare --net`, the port runs
in the wrapper's namespace), `plugin_process_binaries::tests::real_cores`
(TestPluginBinaryRealCores, gated by VEER_RUN_VPN_CORE_TESTS like Go) and
the phase 3 leftover `api::area_tests::benchmark_build_managed_network_statuses`
(BenchmarkBuildManagedNetworkStatuses as an `#[ignore]`d timing test:
Go's fixture of 32 networks, 8 taps, 4 reservations and an egress NAT each,
`VEER_BENCH_REPEAT` builds, default 200). No Rust code under test changed.

**Lints and advisories.** `cargo clippy --workspace --all-targets -- -D
clippy::correctness`: the correctness group fails the gate, everything else
is reported. `-D warnings` needs a baseline of clippy's own lints, and their
counts need the clippy component, which this host does not have (a tool
download; the coordinator left the counts to CI's first portable run in
4h). rustc's warnings
on the Linux target (`--workspace --all-targets`) were 117: 107
`non_snake_case` (veer-app's generated model keeps Go's names where two Go
fields map to one snake-case name, e.g. `plugin_manifest__control`), 7
`mismatched_lifetime_syntaxes` (the vendored boon), 2 `unused_mut`
(vpn_core), 1 `unused_imports` (veer-managednet). The baseline is in
Cargo.toml: `[workspace.lints.rust] non_snake_case = "allow"`, which
crates/veer-app takes with `[lints] workspace = true`; 10 warnings are
left (the three small ones are in a plugin and a crate outside this
group). Next: fix those, count clippy's lints, add the groups that are
clean or nearly so to `[workspace.lints.clippy]` and gate with `-D
warnings`. Advisories: `cargo audit` (cargo-audit, installed by the
portable job with `cargo install --locked`) checks Cargo.lock against the
RustSec database and fails on a vulnerability; it needs no configuration,
which `cargo deny` would (its licenses, bans and sources checks beyond
advisories), and it does govulncheck's job, without govulncheck's
reachability analysis (neither tool has one).

**Dropped from the gates** (they test Go code): `go test ./...`, `go test
-race ./...`, `go vet ./...`, govulncheck, staticcheck and the seven Go fuzz
targets (`FuzzPluginHostFrameDecode` no longer existed in the baseline;
the others fuzz Go's package, manifest, blob, operation and secret
decoders). The Rust ports of those decoders have unit tests but no fuzz
harness: a follow-up (cargo-fuzz needs nightly; a seeded randomized test
per decoder would run on stable). Kept for the driver: `go mod verify`,
`go vet` of the patched driver package and its `go test -c` build.

**plugin-release.yml.** portable, core-dataplane, privileged, flow-churn,
platform-runtime and vpn-cores install the stable Rust toolchain with
rustup (portable: with clippy, and cargo-audit), keep setup-go for the
driver, and call the gates as above; root steps pass the runner user's
CARGO_HOME and RUSTUP_HOME through sudo so one job's builds share their
downloads and target directory. platform-runtime builds natively on both
runners (x86_64, arm64): `cargo test -p veer-app -p veer-sys` for Go's
internal/app, kernelcap and tproxysetup, the new `wireguard` gate profile
(TestVPNWireGuardLinuxIntegration through the driver against the Rust
veer), verify-service-platform.sh (Rust) and the core-dataplane gate. Job
timeouts grew for the Rust builds (portable 75, core-dataplane 60,
privileged 75, flow-churn 50, platform-runtime 90, vpn-cores 60 minutes).
The YAML parses (python3 yaml on the test box); actionlint was not run.

**bootstrap.sh.** The source build no longer installs Go or configures Go
module proxies (install_go_if_needed, configure_go_module_env and the Go
download code are gone, with VEER_GO_VERSION, VEER_GO_SHA256,
VEER_GO_BASE_URL, VEER_GO_CN_BASE_URL, VEER_GOPROXY*, VEER_GOSUMDB* and
VEER_SKIP_GO). Rust is required: without the tools,
VEER_INSTALL_RUST=ask asks on the terminal (default yes) and installs them
without one (as Go was installed), 0 stops before building, 1 installs.
The download region is VEER_DOWNLOAD_REGION (VEER_GO_REGION still read);
the release mode is unchanged. Checked with `bash -n`, `sh
scripts/verify-platform-support.sh` and `python3
scripts/verify-platform-behavior.py` (its source-build decision cases
updated) on the box; the source build itself runs in 4h's platform-build
job (the box has no room for a Rust toolchain).

**Results on the test box** (Debian 12, 6.12.117 cloud kernel, 4 vCPU,
967 MB; prebuilt x86_64 musl inputs: the veer-app test binary plain and
kfuncs, the veer-netservice test binary, the gate's release veer without
LTO, the driver; the gate tree a copy of this checkout's tracked files with
the core objects, the 4a clone's plugin libraries and workers and the
plugin objects built there with clang-18; every run in the wrapper):

| Run | Result | Time on the box |
|---|---|---|
| `core-dataplane` | passed: 22 Rust tests and TestFirewallPluginLinuxIntegration (driver); 17 Rust tests (the hairpin test among them) and the 16 driver tests, TestEgressNATTCSubsetOverridesIntegration and TestLoopbackAccessMatrix included | 380 s |
| `flow-churn` | passed: 18 Rust tests; the 2 rule-mutation tests (both required subtests); TestDaemonChurnSoak 10/10 (descriptors 142 -> 152, threads 44 -> 52, 129.7 s) | 230 s |
| `privileged` | passed: 81 Rust tests; the 2 LAN core egress NAT tests; the netservice port; the 5 PPPoE variants against the Rust veer (the plain one 329 Mbit/s over 8 s); the 8 firewall system and coexistence tests | 540 s |
| `stability` | passed: TestDataplanePluginPipelineStability, 120 s, 213 new-flow batches, 6816 new connections, 24.0 GB long-flow payload | 128 s |
| `wireguard` | passed: TestVPNWireGuardLinuxIntegration against the Rust veer | 80 s |
| `performance`, `VEER_PLUGIN_RELEASE_PERF_PARTS="xdp netfilter"` | passed: XDP plain 27 ns, dispatcher 32 ns (overhead 5 ns, limit 30), 30-34 ns per hook (limit 75); the 30 firewall cases 38-385 ns (limit 1000); netfilter ratios 1.011, 1.020, 0.892 at 1, 4, 8 hooks (limit 0.80) | 61 s |
| `performance`, parts `tc firewall` | not run: the TC matrix and the firewall throughput and floods need several cores and 4 GB (4b ran their driver tests against the Rust veer on a PVE test VM, with the user's OK) | - |
| `portable` | not run as a whole: the box has no cargo, no recent Go and no node. Its parts ran where they can: `riir_test --workspace` on Windows (green), go_driver_build.sh `vet` on Windows (GOOS=linux), verify-platform-support.sh, verify-platform-behavior.py and the job's shellcheck command on the box (clean) | - |
| The new root tests through core_dataplane_run.sh | passed (netfilter ratios 1.022, 0.970, 0.956; Go's original from the driver binary 0.959, 0.955, 0.951; the Go rollback original passed too) | 34 s |
| The root tests of the modules 4g-1 touched (`kernel_runtime_linux::tests::root_`, `plugin_dataplane_linux::tests::root_`), plain / kfuncs | 16 / 16 passed, no skip | 62 s / 61 s |
| The whole unit suite through plugin_integration_run.sh, plain / kfuncs | passed: 1830 / 1838 (4f's 1829 / 1837 and `real_cores`, which skips without VEER_RUN_VPN_CORE_TESTS), TMPDIR empty | 396 s / 406 s |
| plugin_pipeline_run.sh, firewall_prog_run.sh, blackbox_run.sh `lancore` after the refactor | passed (two 4d tests, the ten 4f ports, the two LAN core tests) | 5 s, 10 s, 16 s |
| api_core_netns.sh rust (sysfs mounted again, bridges pinned) | passed: the corpus still matches Go's results | 32 s |
| startup_existing_install.sh (a Go veer of this tree, the gate's Rust veer) | passed: Go creates, Go, Rust and Go again start on the directory, snapshots and logs compare | 46 s |
| verify-vpn-cores.sh's in-process part (no real cores: real_cores skips without VEER_RUN_VPN_CORE_TESTS) | 31 passed (managed process, hand-off, binary store, the rollback port) | 12 s |
| verify-service-platform.sh (Rust by default) | passed: the namespace lifecycle (create, reuse, delete) and the worker launch in the unit, no skip | 5 s |

The host's links, default route, rules and named namespaces were the same
before and after every run (the wrapper prints them); TMPDIR was empty
after every Rust run. One run left a directory in /tmp: the Go driver's
`veer-plugin-catalog-*` copy of wan_core and vpn_core after blackbox_run.sh
`lancore` (its TMPDIR is /tmp, as in 4b), removed. Windows: `riir_test -p
veer-app` plain and kfuncs green (library 1378, one more than 4f: the
real-cores port, which skips there), `riir_test --workspace` green (1951
passed), TMPDIR empty; the Rust timing port of
BenchmarkBuildManagedNetworkStatuses 11.9 ms per build (a debug test
binary) against Go's 9.4-9.6 ms (`go test -bench`, 200 builds, 3 runs),
both on the Windows host.

Coordinator rerun (same day, from the final tree: inputs rebuilt, the
gate tree remade, the driver built with the host's Go): Windows
`riir_test -p veer-app` plain and kfuncs 1378 each, `riir_test
--workspace` 1951, TMPDIR empty, the timing port 12.4 ms per build. On the
box, plain app binary, one profile after another: core-dataplane 382 s,
flow-churn 227 s (churn soak descriptors 153 -> 156, threads 45 -> 51),
privileged 539 s (PPPoE plain variant 336 Mbit/s), stability 128 s (212
new-flow batches, 6784 connections), wireguard 81 s, performance with the
xdp and netfilter parts 61 s (XDP overhead 6 ns, 28-32 ns per hook;
netfilter ratios 0.979, 0.966, 0.927), and verify-vpn-cores.sh's
in-process part (31 passed): all pass, no skip line, every libtest
summary all passed, the host's links, default route, rules and namespaces
the same before and after all 50 wrapper runs. The privileged gate's LAN
core tests left the Go driver's `veer-plugin-catalog-*` copy in /tmp
again (driver runs keep TMPDIR=/tmp), removed. Clippy: no local download;
the portable job's first run (4h) gives the counts for the `-D warnings`
baseline.

**What CI meets that the box could not show.**
- Runner kernels: ubuntu-latest and ubuntu-22.04 run azure kernels (the
  optional-kernel-module job notes 7.0.0-1017/1019-azure on 24.04/26.04),
  not the box's 6.12 cloud kernel; the wrapper has not run there. Mounting
  sysfs, cgroup2 and bpffs in a private mount namespace is plain root on
  any of them, but GitHub's runner cgroup layout differs: the privileged
  tests no longer run under `systemd-run --property=Delegate=yes`, so the
  native-plugin and cgroup tests see the runner session's cgroup (as on the
  box, where they pass); TestCleanupOrphanPluginHostCgroups' port skips
  (and so fails the gate) if the cgroup2 root is not writable there.
- clang: ubuntu-24.04's `clang` is 18 and ubuntu-22.04's (platform-runtime)
  14; there is no `clang-18`/`llvm-strip-19` on 22.04, so the wrapper falls
  back to `clang`/`llvm-strip` for the objects the tests compile at run
  time (Go's runs used the same clang). The core objects come from
  build-all-ebpf.sh with the runner's clang, as before.
- arm64 (ubuntu-24.04-arm, platform-runtime): the whole Rust build, the
  veer-app unit suite, the Go driver, the wireguard and core-dataplane
  gates and the service platform check on aarch64 were not run anywhere
  in 4g-1 (the box is x86_64); the worker triple is aarch64-linux-gnu.
- Build time: each gate job now builds the veer-app test binary (debug),
  veer (release, LTO off), the native plugins and the driver from scratch
  (no cache action); the timeouts were raised by estimate (the box cannot
  build). The portable job also installs cargo-audit from source.
- cargo audit and clippy have not run on this tree (no cargo-audit, no
  clippy component here); their first results come from CI.
- `cargo test --workspace` in portable now runs after build-all-ebpf.sh,
  so veer-app embeds real objects and the worker, and with
  VEER_REQUIRE_NATIVE_PLUGINS=1: the unit tests that skipped on empty
  embeds run there for the first time on GitHub (they pass on the box).
- udev: on CI the wrapper hides the runner's udev from the tests (as on
  the box): new bridges get their MAC from bridge_mac_pin.sh, not udev.
- vpn-cores needs the real cores (downloaded by the script) and runs its
  daemon tests in the runner's namespace, as before; it ran in 4b on a PVE
  test VM, not with this script.

**Rerun.** On the development host:

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-app          # (+ --features veer_kfuncs)
cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-netservice
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
  cargo zigbuild --release --target x86_64-unknown-linux-musl -p veer
GOOS=linux GOARCH=amd64 GOTOOLCHAIN=go1.26.11 sh crates/veer-app/tests/gocompat/go_driver_build.sh <out>/driver.test
```

Strip the test binaries (rust-objcopy --strip-debug), copy them, a tree of
this checkout (its tracked files, internal/app/ebpf/*.o, plugins/*/lib of a
release.sh clone, internal/app/pluginworker/<triple>/ and the worker at the
tree's root, libnative_echo.so) to the test host, build the plugin eBPF
objects there (`sh ./build.sh` in plugins/{packet_observer,pppoe_client,vpn_core,firewall}
with clang-18 under `systemd-run --scope -p MemoryMax=720M`), make the
workers executable, then as root, for each profile:

```sh
env VEER_GATE_PREBUILT=1 VEER_GATE_APP_TEST=<veer-app> VEER_GATE_NETSERVICE_TEST=<veer-netservice> \
  VEER_GATE_VEER=<veer> VEER_GATE_GO_DRIVER=<driver.test> VEER_GATE_NATIVE_ECHO=<tree>/libnative_echo.so \
  VEER_GATE_PLUGIN_WORKER=<tree>/veer-plugin-worker \
  sh <tree>/scripts/verify-plugin-release.sh core-dataplane   # privileged flow-churn stability wireguard performance
```

On a kernel without CONFIG_PPP load the PPP modules and make /dev/ppp
before `privileged` (as blackbox_box.sh does). `VEER_PLUGIN_RELEASE_PERF_PARTS`
picks parts of `performance` (tc xdp netfilter firewall). Delete the
binaries and the tree afterwards; the gate removes its own temporary
directories (/tmp/veer-gate.*, <tree>/.veer-plugin-release.*).

## 11. 4g-2: the QEMU and kernel matrix on the Rust build (2026-11-30)

**What the jobs run now.** kernel-load-matrix, platform-vm and
optional-kernel-module run against the Rust build, with 4g-1's approach:
the Rust ports by exact libtest name (each name checked with `--list`
first, libtest's last summary counting every one as passed, a `skip:` or
`skipped:` line failing the check), the Go tests that start a daemon from
the Go black-box driver (go_driver_build.sh) against the Rust veer, root
runs on a shared host in netns_wrap.sh, and prebuilt inputs for a host
without cargo or Go. Nothing in these jobs builds or runs Go product code
any more; Go builds only the driver (platform-vm, optional-kernel-module).

**Ports** (the jobs needed them; no group had made them):
- TestLoadBundledPluginObjectsSmoke ->
  `kernel_plugin_xdp_linux::tests::root_load_bundled_plugin_objects_smoke`
  (each bundled XDP plugin object loaded as the XDP plugin runtime loads
  it, the dispatcher's program chain in place of its own, one frame through
  it with empty maps: XDP_PASS; the object from VEER_TEST_PLUGINS_DIR, which
  Go read from the repository root).
- TestOptionalKernelModuleWANRecovery ->
  `kernel_module_linux::tests::root_optional_kernel_module_wan_recovery`
  (wan_core's two helper-owned veerwan boundaries, ten rounds of a foreign
  same-name dummy that the repair must leave alone and never publish, then
  the repair, the prepared L2 redirect, the ownership record, the other WAN
  untouched; re-run under `unshare` as Go did). 3c had deferred it to "the
  control runtime"; it was never made.
- scripts/kfuncs-test-loader (Go, 140 lines) -> a second binary of
  veer-ebpf, `veer-kfuncs-test-loader` (crates/veer-ebpf/src/bin/): the same
  JSON (field names matched case-insensitively, as Go's encoding/json), the
  same loading, map entries, tail calls, cls_bpf or tcx attachments, READY
  and cleanup on SIGTERM/SIGINT. veer-ebpf is where it fits: it needs only
  the loader, the netlink TC calls and the tcx links, which veer-ebpf has
  (its spike driver is the precedent); a separate crate would add a
  manifest for one file. The Go program is deleted (Go is only the driver
  after the cutover); its configuration parser has a unit test that runs on
  every host.
- `kfuncs_optional_kernel_module_actual_api` printed its skip without a
  `skip:` prefix (a gate could not see it): it says `skip:` now.

**Job by job** (Go before -> Rust now):

| Job / script | Go before | Rust now |
|---|---|---|
| kernel-load-matrix build | setup-go; build-all-ebpf.sh; `CGO_ENABLED=0 go test -c ./internal/app` | rustup with the musl target, pip ziglang and cargo-zigbuild; build-ebpf.sh and build-plugin-ebpf.sh (no native plugins: nothing here runs one); `CARGO_PROFILE_DEV_DEBUG=0 cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-app` (static; path from cargo's JSON); timeout 25 -> 50 min |
| verify-kernel-load-matrix.py guests | initramfs: busybox, the Go test binary, go.mod, internal/app/ebpf (sources and objects), firewall.o; `FORWARD_RUN_KERNEL_LOAD_SMOKE=1 ./veer.test -test.run '^(TestLoadEmbeddedKernelCollectionsSmoke\|TestLoadBundledPluginObjectsSmoke)$'`; pass = `--- PASS:` for both, no `--- SKIP`/`--- FAIL` | initramfs: busybox, the veer-app test binary (objects embedded), plugins/firewall/firewall.o; `VEER_TEST_PLUGINS_DIR=/repo/plugins ./veer-app.test --include-ignored --exact --test-threads=1 --show-output` the two ports; pass = names listed first, the last summary `ok. 2 passed; 0 failed`, no skip line; `--vmlinuz NAME=PATH` boots a local image too (no download) |
| verify-kernel-load-matrix.py `--host` | the Go test binary in the runner's namespace | the same command in netns_wrap.sh (`--tag kernel-load`, a fresh TMPDIR) |
| platform-vm build | setup-go; build-all-ebpf.sh for gnu and musl; `go build -trimpath` veer; `go test -c ./internal/app` | the same eBPF and native build; veer as release.sh builds it for every distribution (`cargo zigbuild --release --target x86_64-unknown-linux-musl -p veer`, static, both workers embedded; LTO off as the gates build it); the veer-app test binary (static musl, `CARGO_PROFILE_DEV_DEBUG=0`); the Go driver; timeout 35 -> 90 min |
| verify-qemu-platform.py | `--binary`, `--test-binary` (Go) | `--binary` (Rust veer), `--test-binary` (veer-app), `--driver` (Go driver, in the payload as veer-driver.test); `--cache DIR` keeps a checked image |
| verify-vm-guest.sh | deploy.sh with the Go veer; service checks with the Go test binary; dataplane: the Go test binary, 6 tests including the smoke test | deploy.sh with the Rust veer; service checks with veer-app (Rust by default); dataplane: the smoke port from veer-app, then TestTCKernelIPv6Integration, TestXDPKernelIPv4FullNATIntegration, TestXDPKernelIPv6Integration, TestEgressNATTCIntegration, TestEgressNATXDPIntegration from the driver against the Rust veer; a new `dataplane` phase runs that part alone (a test host runs it in the wrapper) |
| verify-openrc-platform.sh | Go `-test.run` patterns, `--- PASS:`/`--- SKIP:` | `VEER_PLATFORM_TEST_FORMAT` as verify-service-platform.sh (rust by default, go kept): the two Rust ports by exact name (checked with `--list`), `test result: ok. 1 passed`, no skip line |
| verify-service-platform.sh | (4g-1) | its Rust skip check also catches `skipped:` |
| optional-kernel-module build | setup-go; build-kernel-module.sh; build-all-ebpf.sh; `go build -tags veer_kfuncs`; `go build ./scripts/kfuncs-test-loader`; `go test -c -tags veer_kfuncs` | rustup (and setup-go for the driver); build-kernel-module.sh; build-all-ebpf.sh; `cargo build --release -p veer --features veer_kfuncs` (LTO off); `cargo build --release -p veer-ebpf --bin veer-kfuncs-test-loader`; `cargo test --no-run --lib -p veer-app --features veer_kfuncs`; go_driver_build.sh; or VEER_KMOD_{VEER,LOADER,APP_TEST,GO_DRIVER} and VEER_KMOD_PREBUILT=1 (prebuilt inputs); timeout 25 -> 90 min |
| packets-bpf, packets-kfuncs, packets-veer | the Go loader; packets-veer the Go kfuncs veer | the Rust loader; packets-veer the Rust kfuncs veer (verify-kfuncs-packets.py unchanged, its guards for 7.0.0-1019-azure kept: no tail call in a subprogram) |
| module | Go kfuncs test binary, `-test.run '^(TestOptionalKernelModule.*\|TestPluginControlNetOwnedLinkMACLinuxIntegration)$'`, host namespace | 11 Rust tests (Lifecycle is 7, ActualAPI, EmbeddedSourceExtracts, WANRecovery, OwnedLinkMAC with its veerwan case) in netns_wrap.sh (`--mask-udev`, fresh TMPDIR and state dir; no bridge pinning, which would mask an unset MAC), names checked, summary `ok. 11 passed`, no skip |
| wireguard | Go kfuncs test binary, TestVPNWireGuardLinuxIntegration, host namespace | the driver against the Rust kfuncs veer (VEER_RUN_KFUNCS_TESTS=1: the hot restart with a live stream and the module identity) in netns_wrap.sh with its own TMPDIR; `--- PASS:` required, no skip |
| vpn | verify-vpn-cores.sh with the Go kfuncs veer (it built its own Go test binary) | verify-vpn-cores.sh (4g-1's) with the Rust kfuncs veer, the veer-app kfuncs test binary and the driver from the build phase |

**Results on the test box** (Debian 12, 6.12.117 cloud kernel; /dev/kvm is
there now, so the guests ran under KVM; prebuilt x86_64 musl inputs from
qemu_matrix_build.sh, the kit's tree with the plugin objects built there by
clang-18 under the 720 MB cap):

| Run | Result | Time |
|---|---|---|
| verify-kernel-load-matrix.py `--host` and three guests from kernel images already on the box (`--vmlinuz`: its own 6.12.117, Debian 11's 5.10.0-32, Ubuntu 22.04's first 5.15.0-25; `--memory 512`) | passed: both ports in each guest and on the host (in the wrapper, TMPDIR empty); the pinned packages were not downloaded | 72 s |
| verify-vm-guest.sh `rocky dataplane` in netns_wrap.sh (`--pin-bridges`): the smoke port from veer-app, the 5 driver tests against the Rust veer (static musl) | passed (the five 7.4, 4.2, 14.8, 9.3, 6.8 s) | 54 s |
| verify-service-platform.sh with the static musl veer-app binary | passed: lifecycle create, reuse, delete and the worker launch | 3 s |
| verify-kernel-module.sh `build` (VEER_KMOD_PREBUILT=1, the four inputs prebuilt; the module built for 6.12.117) | passed | 16 s |
| `packets-bpf` (the Rust loader, all checks: ping, UDP, malformed, the three nonlinear forms, GRO, throughput) | passed | 21 s |
| `load`, `module` (11 Rust tests, the WAN recovery's 10 rounds on veerwan links) | passed, TMPDIR empty | 2 s, 5 s |
| `packets-kfuncs`, `packets-veer` (the Rust kfuncs veer's TC prepared_l2 NAT) | passed | 30 s, 34 s |
| `wireguard` (driver, Rust kfuncs veer; the live stream and module identity across the hot restart) | passed (85.8 s in the test) | 87 s |
| `unload` | passed | 2 s |
| The Go originals of the module phase (riir-go-baseline's `go test -c -tags veer_kfuncs`, same tree, module loaded, in the wrapper) | 5 of 5 passed, every subtest (OwnedLinkMAC's veerwan case included) | 6 s |
| Root tests of the modules 4g-2 touched: `kernel_plugin_xdp_linux::` (4d's XDP tests and the new port), plain / kfuncs; `kernel_module_linux::tests::root_kfuncs_build_load_and_probe` (module built with `veer kfuncs build`, loaded, unloaded) | 10 / 10 passed; passed | 9 s / 9 s; 8 s |
| The whole unit suite (4c's plugin_integration_run.sh rust-unit over 4c's tree), plain / kfuncs | passed: 1830 / 1838 (4g-1's counts: the new tests are root tests), TMPDIR empty | 394 s / 392 s |
| The VM kit itself (qemu_matrix_vm.sh from the kit qemu_matrix_build.sh made): `setup` with VEER_KIT_FETCH=0 (checksums, unpack, plugin objects, the download list), `kmod build packets-bpf load module` (unload after) | PASS each step | 66 s; 46 s |
| Lint: shellcheck 0.9.0 over the portable job's set and the kit scripts, `sh -n`/`bash -n`, the Python scripts parsed, plugin-release.yml parsed (python3 yaml) with its embedded Python compiled, verify-kernel-module-build.py | clean / passed | - |

The host's links, default route, rules and named namespaces were the same
before and after every run; no veer_kfuncs left loaded. The first
wireguard run left the driver's `veer-plugin-catalog-*` copy in /tmp (as
4g-1's LAN core runs did): the step now gives the driver a TMPDIR of its
own, and the rerun left nothing. No Rust bug, no fix.

Windows: `riir_test -p veer-app` plain and kfuncs green (library 1378 each,
the new tests are Linux-only), `riir_test --workspace` green (1952: 4g-1's
1951 and the loader's parser test).

**What the VM and CI meet that the box could not show.** The pinned
distribution kernel packages (debian-11, ubuntu-22.04-ga, -updates,
debian-12) and their download path; the alpine and rocky guests (deploy.sh,
OpenRC, SELinux, reboot) and the guest's own package installs; the VPN
cores phase (no cores on the box); CI's azure kernels (7.0.0-1017/1019:
the JIT bug the packet checks avoid), ubuntu's clang 18 objects and the
builds' time (the timeouts are estimates); `cargo-zigbuild test` on the
runners (the JSON comes through on this host).

**The VM kit.** crates/veer-app/tests/gocompat/qemu_matrix_build.sh builds,
on the development host, the static x86_64 musl inputs (veer and veer
kfuncs, release without LTO; veer-app plain and kfuncs, debug info
stripped; the loader; the Go driver), a tree of the checkout (working tree
files, core objects, x86_64 gnu and musl plugin libraries and workers) and
SHA256SUMS, with qemu_matrix_vm.sh beside them. On a disposable Debian VM
with /dev/kvm, as root, `qemu_matrix_vm.sh` runs `setup` (tools and
checksums checked, tree and binaries unpacked, plugin objects built with
the VM's clang, then every download fetched once into a cache: resumable,
retried, checked against the scripts' pinned sums; `VEER_KIT_FETCH=0` lists
them with the sizes the servers report instead), `kernel-load`
(verify-kernel-load-matrix.py, the four pinned kernels and `--host`),
`qemu alpine|rocky` (verify-qemu-platform.py), `kmod [phase...]`
(verify-kernel-module.sh one phase per invocation from the prebuilt inputs,
the cores from the cache; unload always last), `all`, `status`, `clean`;
each step logs to `<work>/logs/<step>.log` and prints PASS or FAIL.
Downloads (all pinned and checksummed by the scripts): four kernel image
packages (verify-kernel-load-matrix.py KERNELS, first source then the
archive), the alpine 3.19.8 nocloud qcow2 (sha512) and the Rocky 9.8
GenericCloud qcow2 (sha256) (verify-qemu-platform.py IMAGES), Mihomo
1.19.33 and sing-box 1.14.4 (verify-vpn-cores.sh), and inside the guests
apk/dnf packages from the distributions' mirrors.

**Sweep** (what still builds or runs Go): the gates' Go is the driver only
(go_driver_build.sh: plugin-release.yml's core-dataplane, privileged,
flow-churn, platform-runtime, vpn-cores, platform-vm and
optional-kernel-module; portable's `go mod verify` and driver vet).
Left for 4h or phase 6:
- docs/KERNEL.md's loader build line and docs/README.md's platform-vm and
  kernel-load-matrix recipes: updated to the Rust commands by the
  coordinator with this commit. README's `go test ./...` example and the
  flow churn audit (TestKernelFlowTablesAcrossInterfaceChurn, no gate:
  it drives Go's in-process kernel runtime and has no Rust port) are left
  for phase 6 (port the audit or drop it with the Go sources).
- plugins/pppoe_client/test-blackbox-linux.sh: without VEER_BINARY it
  falls back to `go build` (phase 6: cargo build; the gate always passes
  VEER_BINARY).
- scripts/riir/typegen (`go run`): the Go -> Rust type generator (phase 6:
  drop with the Go sources, the generated files stay).
- crates/veer-app/tests/gocompat: the fixture programs (`*.go.txt`), the
  runners' Go builds and the driver (phase 6: the open decision of §3,
  keep the driver or rewrite the black-box tests in Rust).
- release.yml, package-release.sh, release.sh, bootstrap.sh, deploy.sh: no
  Go left (4a, 4g-1).

**On a PVE test VM** (coordinator, same day, the user's OK; a throwaway
clone of the Debian 13 template with `--cpu host`, so /dev/kvm works
nested; 4 cores, 8 GB; switched to the generic 6.12.118 kernel, since the
template's cloud kernel has no headers left on the mirror; deleted
afterwards). The kit ran as CI runs the three jobs. The pinned files came
from the scripts' own URLs or, where those time out from PVE's network
(archive.ubuntu.com), from the Aliyun mirror with the same pinned
checksums; about 0.9 GB. Results:
- kernel-load: Debian 11 5.10.0-32, Ubuntu 22.04 5.15.0-25 and
  5.15.0-203, Debian 12 6.1.0-50 and the host's 6.12.118: both smoke
  ports pass on every one (67 s).
- platform-vm: alpine (Alpine 3.19.8, 6.6.98-virt, OpenRC) 379 s and rocky
  (Rocky 9.8, 5.14.0-687, SELinux enforcing) 275 s pass.
- optional-kernel-module: build, packets-bpf, load, module (11 of 11),
  packets-kfuncs, packets-veer, wireguard, vpn (real Mihomo and sing-box:
  31 in-process tests, the 3 daemon tests through the driver, the
  delegated-cgroup limits test; 405 s), unload: all pass, no oops in
  dmesg.
The first alpine run failed `root_plugin_native_worker_service_launch`:
the worker's comm read "64" (its memory-file path) instead of
"veer-plugins". The cause was the test input, not the product: veer and
the veer-app test binary embed internal/app/pluginworker/<triple>/ at
build time, and this checkout's ignored x86_64-linux-musl worker was a
2026-11-22 build from before the worker named itself (glibc hosts use the
gnu worker, which was current). With the four workers refreshed from the
4a release clone and the kit rebuilt, alpine and rocky passed (above). CI
builds the workers first (build-all-ebpf.sh), so it cannot meet this.
Windows: `riir_test -p veer-app` plain 1378 and kfuncs 1378,
`--workspace` 1952. One kfuncs run failed
`worker::tests::range_worker_speaks_the_daemon_protocol` on a reserved
port another test took in between: fixed separately (a8b5101).

**Rerun.** The box runs (development host, then the test box as root):

```sh
source scripts/riir/env.sh
export CARGO_TARGET_DIR=/d/DevCache/cargo-target/veer-riir
QEMU_KIT_ARTIFACTS=<release.sh clone> sh crates/veer-app/tests/gocompat/qemu_matrix_build.sh <out>
```

Unpack `<out>/tree.tgz` and the binaries on the host (the root disk: about
550 MB unpacked), build the plugin objects (`sh ./build.sh` in
plugins/{packet_observer,pppoe_client,vpn_core,firewall}, clang-18 capped),
then as root, from the tree:

```sh
python3 scripts/verify-kernel-load-matrix.py --test-binary <veer-app-plain> --kernels "" --host \
  --vmlinuz <name>=<vmlinuz>... --memory 512                     # local images only, no download
sh crates/veer-app/tests/gocompat/netns_wrap.sh --pin-bridges -- env VEER_VM_TEST_GUEST=1 \
  sh scripts/verify-vm-guest.sh rocky dataplane                   # veer-linux-amd64, veer-platform.test, veer-driver.test at the tree's root
VEER_PLATFORM_TEST_BINARY=<veer-app-plain> bash scripts/verify-service-platform.sh
env VEER_KMOD_WORK=<dir> VEER_KMOD_PREBUILT=1 VEER_KMOD_VEER=<veer-kfuncs> VEER_KMOD_LOADER=<loader> \
  VEER_KMOD_APP_TEST=<veer-app-kfuncs> VEER_KMOD_GO_DRIVER=<driver.test> \
  sh scripts/verify-kernel-module.sh build packets-bpf load module packets-kfuncs packets-veer wireguard unload
```

The VM: copy `<out>` to it, then `sh <out>/qemu_matrix_vm.sh setup` and
`all` (or the steps one by one), `status`, `clean`.
