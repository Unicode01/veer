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

## Steps

1. **On riir, no merge yet:** remove internal/, main.go, go.mod, go.sum,
   kernel/source.go and its test, and the two generators (their sources
   stay in the archive; the generated files' headers name it); the gates
   build the driver as decided in 1; the verify-*.sh scripts and the
   README and docs lose their Go build paths. Pass: both workflows green
   on riir, and a bootstrap from source on the test box.
2. **riir -> dev** (OK). Tell the OVH session first: the OVH server deploys
   dev, so its next update moves it from Go to Rust by hot restart (the
   path 5b verified).
3. **Test on dev** (OVH runs it; how long is the user's call).
4. **The archive branch** from main (Go), pushed (OK).
5. **dev -> main** (OK), then a release with hand-written notes
   (release-process), then the PVE deploy (OK each).
