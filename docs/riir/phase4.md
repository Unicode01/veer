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
| 4a build and release | release.sh / package-release.sh / build-native-plugins.sh on cargo for amd64 and arm64 (static musl daemon embedding the glibc and musl workers, kfuncs feature, VEER_BUILD_NONCE, version stamping from the tag), release.yml, a release-mode size/startup check, the four plugin worker targets; platform-build retargeted (the static binary on each distro image instead of a distro toolchain build, or rustup in the image: decide and say why) | done (agent, not committed): release.sh builds veer with `cargo zigbuild --locked --release --target <arch>-unknown-linux-musl -p veer` (static non-PIE ELF embedding the eBPF objects and the gnu and musl workers of its architecture; `--features veer_kfuncs` for VEER_KFUNCS_SUPPORT=1; a random VEER_BUILD_NONCE per binary; `--remap-path-prefix` for Go's -trimpath; `cargo fetch --locked` for `go mod download`; without cargo-zigbuild the host architecture only, linked against the host libc); its two `go test` checks are crates/veer/tests/release_checks.rs (`--ignored`, built for the Linux build host), verify-plugin-manifests.sh builds a host veer with cargo, build-native-plugins.sh and release.sh follow CARGO_TARGET_DIR; nothing in the release flow calls Go (bootstrap's source build still installs Go and treats Rust as optional: follow-up). release.yml: no setup-go, timeout 90 min, the arm64 binary checked with `file` and qemu (first `version` line equal to amd64's). platform-build: bootstrap's source build in each image (its own Rust installer, release.sh amd64), then the static binary it built started there (version, help, plugin preflight finding the worker of the image's libc), the BPF weak-inline header check and the Rust ports of the Go tests the job ran; checked in a Debian 11 chroot on the box with a prebuilt binary (VEER_PLATFORM_BINARY), the source build itself only on GitHub. Box, kfuncs release builds, Go -> Rust: size amd64 42.6 -> 30.2 MB, arm64 39.8 -> 27.9 MB; `veer version` median 12.6 -> 1.3 ms; readyz on an existing install (startup harness, release binaries, identical results) 8.4 -> 8.2 s; idle CPU over 120 s daemon 0.09-0.10 -> 0.19-0.20 % (children 0.03-0.05 -> 0.01-0.02 %), daemon PSS 50-68 -> 21.5-23.4 MB, children PSS 35-44 -> 6.9-7.0 MB. opt-level 3 instead of "s": idle CPU 0.15-0.16 %, +21 % size, +4.5 MB PSS, +50 % build time, so the profile stays; the idle gap is the native plugin VM thread and runtime wakeups, not codegen (phase 5). Local release.sh amd64 arm64: 33 min on 8 cores, about 14 min per daemon (one codegen unit). Left for 4g/4h: both jobs on GitHub, the five source builds, arm64 on the arm64 runner |
| 4b black-box retarget | the 34 Go-driven tests, PPPoE black box (5 variants), churn soak, VPN cores, service platform against the Rust binary on the box (perf matrix and floods on the PVE test VM, ask first); fix the Rust bugs found; scripts take the binary to test | todo |
| 4c plugin integration (in-process) | plugin_integration_linux_test.go and the rest of the privileged pattern's plugin tests (native plugins, host isolation, control net, net policy, tun/tap, crash recovery, WAN/LAN core, action apply) | todo |
| 4d kernel plugin pipeline | kernel_runtime_plugin_pipeline_linux_test.go (the TC pipeline traffic tests 3c-9 deferred), XDP chain/fallback/egress, map handoff, netfilter plugin integration, ordered XDP->TC chain | todo |
| 4e core dataplane (in-process) | egress NAT in-process tests, flow cache, fragments, hairpin, map layout copy, kernel_runtime_stats, the 18 flow purge/churn tests, the bundled plugin dataplane tests | todo |
| 4f firewall plugin | the firewall program and ext-program tests (test_run on the plugin objects), benches and perf tests, the system tests' in-process parts | todo |
| 4g gates and matrix | plugin-release.yml jobs on Rust (portable: cargo test/clippy/audit, WebUI e2e against the Rust daemon; the privileged, core-dataplane and flow-churn gates on the Rust test binaries and binary; kernel-load-matrix, platform-vm and optional-kernel-module scripts on libtest filters and the Rust binary) | todo |
| 4h CI on GitHub | push `riir` (ask), run both workflows, fix until green | todo |

Leftovers from phase 3 that land here: 3c-3's four runtime-applier fake
tests (4c), the lan_core bundled-tree cases of plugin_runtime_test.go
(4c), BenchmarkBuildManagedNetworkStatuses (4e), the half of
TestBackgroundReconcilePassDefersToAPIMutation without HTTP (4c), tests
that leave directories under TMPDIR (userspace_hotrestart, procmgr_ipc,
plugin_control_process), the one-off handoff_file_follows_go failure.
