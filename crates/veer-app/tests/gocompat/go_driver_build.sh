#!/bin/sh
# Builds the Go black-box driver (docs/riir/phase4.md §5 and §10, phase6.md):
# `go test -c ./internal/app` of the Go baseline's sources (go_source.sh:
# d136a63, or VEER_GO_SRC) with blackbox_driver.patch applied through go's
# -overlay, so the Go tree stays as the baseline has it. The driver runs the
# Go tests that start a daemon against FORWARD_PERF_BINARY / VEER_BINARY (the
# Rust veer). This checkout's internal/app/ebpf/*.o must be built: the Go
# build embeds them (go_source.sh copies them into the Go tree).
#
# The driver finds the tree it tests by walking up from its working
# directory to a go.mod, or (the patch) to a Cargo.toml next to
# internal/app/ebpf: run it from this checkout's internal/app.
#
# usage: go_driver_build.sh <output binary> [vet]
#   vet   also runs `go vet` over the patched package
# Go's environment applies (GOOS, GOARCH, GOTOOLCHAIN, GOCACHE, ...);
# CGO_ENABLED defaults to 0. Needs go, git (or VEER_GO_SRC), tar, patch and
# python3.
set -eu
OUT=$1
VET=${2:-}
case "$OUT" in /*) ;; *) OUT=$(pwd)/$OUT ;; esac
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../../.." && pwd)
PATCH_FILE=$HERE/blackbox_driver.patch
WORK=$(mktemp -d "${TMPDIR:-/tmp}/veer-go-driver.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

# The objects a linux build without the veer_kfuncs tag embeds.
for object in forward-tc-bpf.o forward-xdp-bpf.o plugin-xdp-dispatcher-bpf.o; do
	[ -f "$REPO/internal/app/ebpf/$object" ] ||
		{ echo "go_driver_build.sh: internal/app/ebpf/$object is not built (scripts/build-ebpf.sh)" >&2; exit 1; }
done
GOTREE=$WORK/go
sh "$HERE/go_source.sh" "$GOTREE"

# go on Windows (Git Bash) wants Windows paths in the overlay.
native_path() {
	if command -v cygpath >/dev/null 2>&1; then cygpath -w "$1"; else printf '%s\n' "$1"; fi
}

files=$(sed -n 's|^+++ b/\([^	]*\).*|\1|p' "$PATCH_FILE")
[ -n "$files" ] || { echo "go_driver_build.sh: no files in $PATCH_FILE" >&2; exit 1; }
for file in $files; do
	mkdir -p "$WORK/overlay/$(dirname "$file")"
	cp "$GOTREE/$file" "$WORK/overlay/$file"
done
(cd "$WORK/overlay" && patch -p1 --quiet <"$PATCH_FILE") || { echo "go_driver_build.sh: blackbox_driver.patch does not apply" >&2; exit 1; }
for file in $files; do
	printf '%s\t%s\n' "$(native_path "$GOTREE/$file")" "$(native_path "$WORK/overlay/$file")"
done | python3 -c 'import json, sys
pairs = [line.rstrip("\r\n").split("\t") for line in sys.stdin if line.strip()]
print(json.dumps({"Replace": {a: b for a, b in pairs}}))' >"$WORK/overlay.json"
overlay=$(native_path "$WORK/overlay.json")

export CGO_ENABLED="${CGO_ENABLED:-0}"
cd "$GOTREE"
if [ "$VET" = vet ]; then
	go vet -overlay "$overlay" ./internal/app
fi
go test -c -overlay "$overlay" -o "$OUT" ./internal/app
