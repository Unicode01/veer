#!/bin/bash
# Builds the inputs of the phase 4d kernel plugin pipeline runs
# (plugin_pipeline_run.sh) on the development host (Linux, or Windows Git
# Bash with cargo-zigbuild):
#   <out>/app.test        the Go originals: GOOS=linux CGO_ENABLED=0
#                         GOTOOLCHAIN=go1.26.11 go test -c ./internal/app of
#                         the Go baseline (go_source.sh: d136a63, or
#                         VEER_GO_SRC; the eBPF objects
#                         of PLUGIN_PIPELINE_EBPF, default this checkout's
#                         internal/app/ebpf; its plugin workers from the
#                         artifacts)
#   <out>/veer-app-plain  the Rust veer-app library test binary, x86_64 musl,
#   <out>/veer-app-kfuncs debug info stripped; the second with
#                         --features veer_kfuncs
#   <out>/tree.tgz        what the tests read: go.mod, internal/app/ (Go's
#                         working directory), plugins/include and
#                         plugins/packet_observer (and wan_core, lan_core,
#                         vtolocal for the unit suite) with their x86_64 native
#                         libraries, and the plugin worker (gnu)
# and a .gz of each binary for the upload. PLUGIN_PIPELINE_ARTIFACTS is a
# tree laid out like this checkout with the built plugin libraries and
# workers (a release.sh clone; default this checkout).
# PLUGIN_PIPELINE_SKIP_GO=1 / PLUGIN_PIPELINE_SKIP_RUST=1 skip a side.
#
# usage: plugin_pipeline_build.sh <out dir>
set -euo pipefail
OUT=$1
REPO=$(cd "$(dirname "$0")/../../../.." && pwd)
ART=${PLUGIN_PIPELINE_ARTIFACTS:-$REPO}
EBPF=${PLUGIN_PIPELINE_EBPF:-$REPO/internal/app/ebpf}
mkdir -p "$OUT"

if [ "${PLUGIN_PIPELINE_SKIP_GO:-}" != 1 ]; then
	GOCOPY=$OUT/go
	rm -rf "$GOCOPY"
	sh "$REPO/crates/veer-app/tests/gocompat/go_source.sh" "$GOCOPY"
	cp "$EBPF"/*.o "$GOCOPY/internal/app/ebpf/"
	for t in x86_64-linux-gnu x86_64-linux-musl; do
		mkdir -p "$GOCOPY/internal/app/pluginworker/$t"
		cp "$ART/internal/app/pluginworker/$t/veer-plugin-worker" "$GOCOPY/internal/app/pluginworker/$t/"
	done
	(cd "$GOCOPY" && GOTOOLCHAIN=go1.26.11 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -ldflags="-s -w" -o "$OUT/app.test" ./internal/app)
	rm -rf "$GOCOPY"
	gzip -kf "$OUT/app.test"
fi

if [ "${PLUGIN_PIPELINE_SKIP_RUST:-}" != 1 ]; then
	: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR (absolute)}"
	objcopy=$(ls "$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-objcopy* | head -1)
	for variant in plain kfuncs; do
		features=""
		[ "$variant" = kfuncs ] && features="--features veer_kfuncs"
		# shellcheck disable=SC2086
		bin=$(cd "$REPO" && cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-app $features 2>&1 |
			sed -n 's/.*Executable unittests src[\\/]lib.rs (\(.*\))$/\1/p' | tail -1)
		[ -n "$bin" ] || { echo "no veer-app test binary for $variant" >&2; exit 1; }
		case "$bin" in /*|?:*) ;; *) bin="$REPO/$bin" ;; esac
		"$objcopy" --strip-debug "$bin" "$OUT/veer-app-$variant"
		gzip -kf "$OUT/veer-app-$variant"
	done
fi

stage=$OUT/stage
rm -rf "$stage"
mkdir -p "$stage/tree/internal/app" "$stage/tree/plugins"
# The Go tests find the tree by a go.mod (findRepoRoot only looks for the
# file); this checkout has none since the Go sources left it.
echo 'module github.com/Unicode01/veer' >"$stage/tree/go.mod"
cp -r "$REPO/plugins/include" "$stage/tree/plugins/"
# packet_observer for the pipeline tests; the bundled plugins the unit
# suite's bundled-tree cases copy (4c's tree), each with its x86_64 builds.
for id in packet_observer wan_core lan_core vtolocal; do
	cp -r "$REPO/plugins/$id" "$stage/tree/plugins/"
	rm -rf "$stage/tree/plugins/$id/lib" "$stage/tree/plugins/$id/target"
	for t in x86_64-linux-gnu x86_64-linux-musl; do
		mkdir -p "$stage/tree/plugins/$id/lib/$t"
		cp "$ART/plugins/$id/lib/$t/lib$id.so" "$stage/tree/plugins/$id/lib/$t/"
	done
done
cp "$ART/internal/app/pluginworker/x86_64-linux-gnu/veer-plugin-worker" "$stage/tree/veer-plugin-worker"
(cd "$stage" && tar -czf "$OUT/tree.tgz" tree)
rm -rf "$stage"
ls -la "$OUT"
