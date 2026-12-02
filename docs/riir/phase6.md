# Phase 6 — cutover (draft, 2026-12-02)

The user's plan (2026-11-30): when phases 4 and 5 are done, `riir` goes
into dev in full and dev keeps only Rust: the Go sources, Go tools and
Go-only scripts leave it, and scripts, release and CI work without Go.
After testing on dev, main's Go code is archived in a branch of its own
and main becomes Rust too: Rust is the mainline, Go lives only in the
archive branch. Every step below needs the user's OK at the time.

## Where things stand

- origin/dev is the Go baseline itself (d136a63, no commits since), and
  `riir` contains it (124 commits on top), so riir -> dev is a
  fast-forward; no Go fix made after the baseline needs porting.
- The packaging is already Go-free: release.sh builds the Rust daemon
  (cargo-zigbuild, zig 0.15), bootstrap.sh and deploy.sh only use
  `GOARCH` as the name of the architecture suffix, and the release
  package's names and layout are Go's (RIIR.md §3.5). The Release
  workflow on riir builds without Go.
- Go is left in: the Go daemon (internal/, main.go, go.mod, go.sum),
  kernel/source.go (the Go build's embed of the kfuncs module source; the
  Rust build embeds it through crates/veer-app/build.rs), two generators
  whose output is committed (scripts/riir/typegen for model.rs and the
  round-trip tests, crates/veer-gocompat/tests/fixtures/gen for the gocompat
  tables and fixtures), and the gates: plugin-release.yml sets up Go (8
  setup-go steps) to build the black-box driver (go_driver_build.sh: the
  checkout's Go test sources with blackbox_driver.patch) and runs it
  against the Rust daemon, through verify-plugin-release.sh and the
  verify-*.sh platform scripts. The gates' in-process Go tests were
  ported in 4c-4g (verify-plugin-release.sh runs the Rust ports by
  libtest name); only the black-box tests still need Go.

## Decisions before the dev merge

1. **The black-box driver.** The gates drive the Rust daemon with 34 Go
   black-box tests (and the PPPoE black box), built from the checkout's Go
   sources. On a Go-free dev:
   - (a) build the driver in CI from a fixed Go source, the tag
     `riir-go-baseline` or the archive branch: go_driver_build.sh checks
     that ref out next to the tree. Coverage stays as it is; the driver
     stays at the baseline, so behaviour added after the cutover needs
     Rust tests. Needs the tag pushed (today it is local only), or the
     archive branch made before the dev merge.
   - (b) port the black-box tests to Rust (cargo integration tests that
     start the binary). Removes Go from CI entirely; the larger job.
   Proposal: (a) now, (b) as later work.
2. **The archive branch's name** (for example `go-archive`), and whether
   `riir-go-baseline` is pushed.

Decided 2026-12-02 (by the coordinator, under the user's delegation of the
steps that leave main alone): 1 is (a), with the commit hash d136a63
instead of a tag, so `riir-go-baseline` stays local; 2 is `go-archive`,
created from main right before dev -> main.

## Steps

1. **On riir, no merge yet:** remove internal/, main.go, go.mod, go.sum,
   kernel/source.go and its test, and the two generators (their sources
   stay in the archive; the generated files' headers name it); the gates
   build the driver as decided in 1; the verify-*.sh scripts and the
   README and docs lose their Go build paths. Pass: both workflows green
   on riir, and a bootstrap from source on the test box.

   Done on riir (2026-12-02, 5233b71..d5691ac, pushed; riir is not dev,
   so nothing deployed changes): the Go files of internal/ (its eBPF, web, web_test, web_e2e
   and pluginworker stay), main.go, go.mod, go.sum, kernel/source.go and
   its test, scripts/riir/typegen and crates/veer-gocompat/tests/fixtures/gen
   are gone. The generators were never in the Go baseline (riir added
   them), so they live in this history before the removal, not in d136a63
   or an archive of main; crates/veer-model/README.md says how to run them.
   The driver follows 1(a) with the commit instead of the tag:
   crates/veer-app/tests/gocompat/go_source.sh puts d136a63 (git archive,
   `git fetch --depth 1 origin <hash>` in a shallow checkout; origin/dev
   has it, so nothing needs pushing) or VEER_GO_SRC in a directory;
   go_driver_build.sh and the A/B build scripts build from it.
   blackbox_driver.patch also lets findRepoRoot take a Cargo.toml next to
   internal/app/ebpf (the gates run the driver in this tree). CI pins Go
   1.26.11 (the baseline's go.mod); the jobs that build the driver as root
   fetch the baseline as the runner user first (git refuses a checkout
   root does not own). The platform scripts' Go test binary option is
   gone. Checked locally (driver build and vet, cargo check of the
   workspace, the Windows tests of veer-app, veer-gocompat and
   veer-model, the WebUI Node tests) and on the test box (the driver's
   mutation group from a tree without go.mod against the 361304f Rust
   binary: both tests pass). Both workflows pass on d5691ac: Plugin
   release gates run 46737779048 (17 of 17 jobs; each fetched d136a63 by
   hash and built the driver from it) and Release run 46737786809. The
   gate perf group ran on the test box after all and passes (phase5.md
   §12).

   Bootstrap from source (2026-12-02, a throwaway PVE VM: Debian 13
   template, 4 cores, 8 GB, generic kernel 6.12.118 with headers; deleted
   afterwards), `bootstrap.sh` with VEER_REF=riir from a bundle of riir,
   VEER_DOWNLOAD_REGION=cn, VEER_INSTALL_RUST=1:
   - The default run failed after 650 s with "No space left on device":
     /tmp is a 3.9 GB tmpfs and the build peaked at 6.3 GB (Rust
     toolchain 1.7 GB, repository 4.5 GB, most of it the dev-profile
     build of release.sh's release checks with debug info and
     incremental state). With the work directory on disk the same run
     passed (869 s; service, readyz, WebUI, API, no journal errors).
   - Fixed in 1316fde (the VM ran it as 0f5ded7, whose space figures
     were then set from these measurements): release.sh builds the checks without debug info
     and incremental state; without VEER_WORKDIR a source build takes the
     first of /tmp and /var/tmp that has the room and is not a tmpfs; a
     source build stops before installing anything when the work
     directory is too small (scripts/verify-platform-behavior.py tests
     both; on the VM a 1 GB work directory stopped in 3 s, saying how
     much it needs).
   - Then the default path again, over the running install with five
     bundled plugins enabled and VEER_BUILD_KERNEL_MODULE=1
     VEER_INSTALL_KERNEL_MODULE=1 (PVE's deploy): /var/tmp chosen, peak
     3.35 GB (toolchain 1.69, repository 1.72), the plugin bundle built
     for the installed plugins, veer_kfuncs built and loaded, hot restart
     through readyz, the five plugins active, no journal errors (757 s).
     The first attempt stopped at `make: not found`: make is a stated
     requirement of the module build that bootstrap does not install, as
     in the Go baseline.

   CI on 26d900e: Release passed; the gates' portable job failed
   `plugin_process_handoff_linux::tests::handoff_file_follows_go`
   (NotFound reading the handoff file it had just written; the same test
   failed once on 2026-11-30). The test's StateDir declared the ENV_LOCK
   guard before its HotRestartTestEnv, and struct fields drop in
   declaration order: the lock was released before the environment was
   put back, so a test that took the lock next could have its state roots
   reset under it. Fixed in f0aa93e (the env field first); the other
   guards that hold ENV_LOCK restore the environment in a Drop impl,
   which runs before any field is dropped. Reproduced on the test box
   (2026-12-02) only with a delay added at the start of
   HotRestartTestEnv's drop, 30 runs of the module each: at 300 us the
   old order failed 8 times, every time this test at the same line with
   the same NotFound, and the new order never; at 0, 2000 and 8000 us
   neither failed (new order 0 of 120 in all). Without the delay neither
   order failed in 150 runs, nor in 200 pinned to one busy CPU. Both
   workflows pass on
   f0aa93e: Plugin release gates run 46813735867 (17 of 17 jobs) and
   Release run 46813741252.
2. **riir -> dev** (OK). Tell the OVH session first: the OVH server deploys
   dev, so its next update moves it from Go to Rust by hot restart (the
   path 5b verified).

   Done 2026-12-02 (the user delegated the steps that leave main alone):
   the OVH session was told, then dev was fast-forwarded d136a63 ->
   598761e and pushed; main is unchanged. CI on dev 598761e: Release run
   46816325464 passes; Plugin release gates run 46816325524 passes on
   attempt 2 (attempt 1 lost only platform-runtime on arm64, to a
   half-synced ports.ubuntu.com index in apt-get update).
3. **Test on dev** (OVH runs it; how long is the user's call). Started
   2026-12-02; the user chose one week, to 2026-12-09. OVH updated the
   same day by deploy.sh hot restarts, 0745351 -> Go d136a63 -> Rust
   7f400f1 (reported by the OVH session; both pre-checks "hot", the probe
   through the server answered 139/139 and 152/152, the held idle TCP
   stream was not cut; the port-forward TCP stall of 5b was not measured,
   the stream sent no data). Two findings it reported, both seen on Go
   versions too, not fixed:
   - After each hot restart "plugin worker resource limits unavailable:
     delegated cgroup contains a process outside the Veer process tree".
     The check runs once per daemon and its error is kept for the rest of
     the run (plugin_host_sandbox_linux.rs, as in Go). OVH thinks the
     detached shared-proxy of the old daemon was still in the cgroup for
     about 2 s; not reproduced here.
   - The TC attachments went from 12 to 11 after a hot restart on
     2026-11-29: enp5s0f0 (a port of vmbr0) has no forward hook any more,
     only reply. Forward hooks follow the rules' resolved in-interfaces,
     and OVH's backups from 11-19 to 12-02 name only vmbr0 there, so no
     rule asks for a forward hook on enp5s0f0 today. That restart kept
     version 0745351 and turned plugins on; the 12 was logged by the old
     process, whose config had them off. What the extra one was stays
     open: the log gives only a count. Go d136a63 and Rust 7f400f1 both
     hold 11, so it is not a Rust difference.
4. **The archive branch** from main (Go), pushed (OK).
5. **dev -> main** (OK), then a release with hand-written notes
   (release-process), then the PVE deploy (OK each).
