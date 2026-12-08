#!/bin/bash
# Builds the inputs of the phase 4b black-box runs (blackbox_run.sh) on the
# development host (Linux, or Windows Git Bash with cargo-zigbuild):
#   <out>/app.test     the Go test driver: GOOS=linux CGO_ENABLED=0
#                      GOTOOLCHAIN=go1.26.11 go test -c ./internal/app of the
#                      Go baseline (go_source.sh: d136a63, or VEER_GO_SRC),
#                      with blackbox_driver.patch applied (the churn soak's
#                      goroutine sample, the firewall perf harness's stale
#                      control.js check, the repo root of a Rust tree;
#                      BLACKBOX_DRIVER_UNPATCHED=1 skips it)
#   <out>/veer-go      the Go baseline daemon from the same copy (-tags
#                      veer_kfuncs, like release.sh with VEER_KFUNCS_SUPPORT=1)
#   <out>/veer-rust    cargo zigbuild --release --target
#                      x86_64-unknown-linux-musl -p veer --features veer_kfuncs
#                      (BLACKBOX_RUST_PROFILE=debug: a debug build, debug info
#                      stripped; BLACKBOX_RUST_VEER=<file>: use that binary)
#   <out>/tree.tgz     the copy as the tests read it: go.mod, internal/app
#                      with the eBPF objects, plugins/ with the bundled
#                      plugins' native libraries (x86_64 gnu and musl, built
#                      by scripts/build-native-plugins.sh or release.sh); the
#                      plugins' eBPF objects are built on the test host
#                      (blackbox_box.sh setup), where clang is
#   and a .gz of each binary for the upload.
# Both daemons embed the plugin workers of internal/app/pluginworker/
# x86_64-linux-{gnu,musl} (Go through go:embed, Rust through its build
# script) and the eBPF objects of internal/app/ebpf. The workers and the
# plugin libraries come from BLACKBOX_ARTIFACTS (a tree laid out like this
# checkout, for example a release.sh clone), by default this checkout.
#
# usage: blackbox_build.sh <out dir>
set -euo pipefail
OUT=$1
REPO=$(cd "$(dirname "$0")/../../../.." && pwd)
ART=${BLACKBOX_ARTIFACTS:-$REPO}
GOCOPY=$OUT/go
mkdir -p "$OUT"
rm -rf "$GOCOPY"
# The Go baseline with this checkout's eBPF objects.
sh "$REPO/crates/veer-app/tests/gocompat/go_source.sh" "$GOCOPY"
for t in x86_64-linux-gnu x86_64-linux-musl; do
	mkdir -p "$GOCOPY/internal/app/pluginworker/$t"
	cp "$ART/internal/app/pluginworker/$t/veer-plugin-worker" "$GOCOPY/internal/app/pluginworker/$t/"
done
if [ "${BLACKBOX_DRIVER_UNPATCHED:-}" != 1 ]; then
	(cd "$GOCOPY" && patch -p1 < "$REPO/crates/veer-app/tests/gocompat/blackbox_driver.patch")
fi

export GOTOOLCHAIN=go1.26.11
(cd "$GOCOPY" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -ldflags="-s -w" -o "$OUT/app.test" ./internal/app)
(cd "$GOCOPY" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags veer_kfuncs -ldflags="-s -w" -trimpath -o "$OUT/veer-go" .)

if [ -n "${BLACKBOX_RUST_VEER:-}" ]; then
	cp "$BLACKBOX_RUST_VEER" "$OUT/veer-rust"
else
	: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR (absolute)}"
	case "${BLACKBOX_RUST_PROFILE:-release}" in
	release)
		(cd "$REPO" && cargo zigbuild --release --target x86_64-unknown-linux-musl -p veer --features veer_kfuncs)
		cp "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/release/veer" "$OUT/veer-rust"
		;;
	debug)
		(cd "$REPO" && cargo zigbuild --target x86_64-unknown-linux-musl -p veer --features veer_kfuncs)
		objcopy=$(ls "$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-objcopy* | head -1)
		"$objcopy" --strip-debug "$CARGO_TARGET_DIR/x86_64-unknown-linux-musl/debug/veer" "$OUT/veer-rust"
		;;
	esac
fi

stage=$OUT/stage
rm -rf "$stage"
mkdir -p "$stage"
cp -r "$GOCOPY" "$stage/tree"
rm -rf "$stage/tree/docs" "$stage/tree/whmcs" "$stage"/tree/plugins/*/*.o
for lib in "$ART"/plugins/*/lib; do
	id=$(basename "$(dirname "$lib")")
	for t in x86_64-linux-gnu x86_64-linux-musl; do
		[ -d "$lib/$t" ] || continue
		mkdir -p "$stage/tree/plugins/$id/lib"
		cp -r "$lib/$t" "$stage/tree/plugins/$id/lib/"
	done
done
(cd "$stage" && tar -czf "$OUT/tree.tgz" tree)
rm -rf "$stage"
for b in app.test veer-go veer-rust; do gzip -kf "$OUT/$b"; done
ls -la "$OUT"
