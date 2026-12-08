#!/bin/bash
# Builds the inputs of the phase 4e core dataplane runs
# (core_dataplane_run.sh) on the development host (Linux, or Windows Git
# Bash with cargo-zigbuild):
#   <out>/app.test        the Go originals: GOOS=linux CGO_ENABLED=0
#                         GOTOOLCHAIN=go1.26.11 go test -c ./internal/app of
#                         the Go baseline (go_source.sh: d136a63, or
#                         VEER_GO_SRC; the eBPF objects
#                         of CORE_DATAPLANE_EBPF, default this checkout's
#                         internal/app/ebpf; its plugin workers from the
#                         artifacts)
#   <out>/veer-app-plain  the Rust veer-app library test binary, x86_64 musl,
#   <out>/veer-app-kfuncs debug info stripped; the second with
#                         --features veer_kfuncs
#   <out>/tree.tgz        what the tests read: go.mod, internal/app/ (Go's
#                         working directory) with the eBPF sources, headers and
#                         objects (Go's load smoke test checks that the objects
#                         are newer than their sources), plugins/include,
#                         plugins/packet_observer with its x86_64 native
#                         libraries, the pppoe_client sources, and the plugin
#                         worker (gnu)
# and a .gz of each binary for the upload. CORE_DATAPLANE_ARTIFACTS is a
# tree laid out like this checkout with the built plugin libraries and
# workers (a release.sh clone; default this checkout).
# CORE_DATAPLANE_SKIP_GO=1 / CORE_DATAPLANE_SKIP_RUST=1 skip a side.
#
# usage: core_dataplane_build.sh <out dir>
set -euo pipefail
OUT=$1
REPO=$(cd "$(dirname "$0")/../../../.." && pwd)
ART=${CORE_DATAPLANE_ARTIFACTS:-$REPO}
EBPF=${CORE_DATAPLANE_EBPF:-$REPO/internal/app/ebpf}
mkdir -p "$OUT"

if [ "${CORE_DATAPLANE_SKIP_GO:-}" != 1 ]; then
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

if [ "${CORE_DATAPLANE_SKIP_RUST:-}" != 1 ]; then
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
mkdir -p "$stage/tree/internal/app/ebpf" "$stage/tree/plugins"
# The Go tests find the tree by a go.mod (findRepoRoot only looks for the
# file); this checkout has none since the Go sources left it.
echo 'module github.com/Unicode01/veer' >"$stage/tree/go.mod"
# Go's TestLoadEmbeddedKernelCollectionsSmoke checks the objects against
# their sources and headers (cp -p keeps the times that check compares).
cp -p "$EBPF"/*.o "$stage/tree/internal/app/ebpf/"
cp -p "$REPO"/internal/app/ebpf/*.c "$stage/tree/internal/app/ebpf/"
cp -rp "$REPO/internal/app/ebpf/include" "$stage/tree/internal/app/ebpf/"
touch "$stage"/tree/internal/app/ebpf/*.o
cp -r "$REPO/plugins/include" "$stage/tree/plugins/"
# packet_observer for the flow cache hook tests, with its x86_64 builds;
# pppoe_client's sources for the PPPoE MSS clamp test (it compiles them).
cp -r "$REPO/plugins/packet_observer" "$stage/tree/plugins/"
rm -rf "$stage/tree/plugins/packet_observer/lib" "$stage/tree/plugins/packet_observer/target"
for t in x86_64-linux-gnu x86_64-linux-musl; do
	mkdir -p "$stage/tree/plugins/packet_observer/lib/$t"
	cp "$ART/plugins/packet_observer/lib/$t/libpacket_observer.so" "$stage/tree/plugins/packet_observer/lib/$t/"
done
mkdir -p "$stage/tree/plugins/pppoe_client"
cp "$REPO/plugins/pppoe_client/plugin.json" "$REPO/plugins/pppoe_client/pppoe_tunnel.bpf.c" "$stage/tree/plugins/pppoe_client/"
cp "$ART/internal/app/pluginworker/x86_64-linux-gnu/veer-plugin-worker" "$stage/tree/veer-plugin-worker"
(cd "$stage" && tar -czf "$OUT/tree.tgz" tree)
rm -rf "$stage"
ls -la "$OUT"
