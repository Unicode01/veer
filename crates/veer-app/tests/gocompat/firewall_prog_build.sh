#!/bin/bash
# Builds the inputs of the phase 4f firewall plugin program runs
# (firewall_prog_run.sh) on the development host (Linux, or Windows Git
# Bash with cargo-zigbuild):
#   <out>/app.test, <out>/veer-app-plain, <out>/veer-app-kfuncs
#                       the Go test binary of the Go baseline and the Rust
#                       veer-app library test binaries, built by 4e's
#                       core_dataplane_build.sh (its CORE_DATAPLANE_*
#                       variables apply; its tree.tgz is left as
#                       core-tree.tgz)
#   <out>/veer-ebpf-test the veer-ebpf library test binary, x86_64 musl,
#                       debug info stripped (its kernel tests: the test-run
#                       context 4f added)
#   <out>/fw-tree.tgz   what the firewall program tests read: go.mod,
#                       internal/app/ (Go's working directory, where its
#                       findRepoRoot starts), plugins/include and
#                       plugins/firewall's sources (firewall_prog_run.sh
#                       setup builds firewall.o there on the test host, so
#                       Go and Rust load the same object)
# and a .gz of each binary for the upload.
#
# usage: firewall_prog_build.sh <out dir>
set -euo pipefail
OUT=$1
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../../.." && pwd)
mkdir -p "$OUT"

bash "$HERE/core_dataplane_build.sh" "$OUT"
mv -f "$OUT/tree.tgz" "$OUT/core-tree.tgz"

if [ "${CORE_DATAPLANE_SKIP_RUST:-}" != 1 ]; then
	: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR (absolute)}"
	objcopy=$(ls "$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-objcopy* | head -1)
	bin=$(cd "$REPO" && cargo-zigbuild test --no-run --lib --target x86_64-unknown-linux-musl -p veer-ebpf 2>&1 |
		sed -n 's/.*Executable unittests src[\\/]lib.rs (\(.*\))$/\1/p' | tail -1)
	[ -n "$bin" ] || { echo "no veer-ebpf test binary" >&2; exit 1; }
	case "$bin" in /*|?:*) ;; *) bin="$REPO/$bin" ;; esac
	"$objcopy" --strip-debug "$bin" "$OUT/veer-ebpf-test"
	gzip -kf "$OUT/veer-ebpf-test"
fi

stage=$OUT/fw-stage
rm -rf "$stage"
mkdir -p "$stage/tree/internal/app" "$stage/tree/plugins/firewall"
# The Go tests find the tree by a go.mod (findRepoRoot only looks for the
# file); this checkout has none since the Go sources left it.
echo 'module github.com/Unicode01/veer' >"$stage/tree/go.mod"
cp -r "$REPO/plugins/include" "$stage/tree/plugins/"
cp "$REPO/plugins/firewall/build.sh" "$REPO/plugins/firewall/firewall.bpf.c" "$REPO/plugins/firewall/plugin.json" "$stage/tree/plugins/firewall/"
(cd "$stage" && tar -czf "$OUT/fw-tree.tgz" tree)
rm -rf "$stage"
ls -la "$OUT"
