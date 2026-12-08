#!/bin/sh
# Materializes the Go baseline's source tree in a directory. The Go daemon
# left this tree in phase 6 (docs/riir/phase6.md); what still builds Go
# (the black-box driver of go_driver_build.sh, the A/B tools next to this
# script) builds it from the baseline: d136a63, tag riir-go-baseline, the
# last Go commit (its internal/, main.go, go.mod and go.sum are the ones
# this tree removed).
#
# usage: go_source.sh <dest dir>
#   <dest dir> is created; it must not exist or be empty.
#   VEER_GO_SRC=<dir>  copy that Go checkout instead (everything but .git
#                      and node_modules, as it is on disk)
#   VEER_GO_REF=<ref>  the commit to archive from this repository (default
#                      the full d136a63 hash); fetched from origin with
#                      `git fetch --depth 1 origin <ref>` when the object is
#                      missing (a shallow CI checkout)
# This checkout's built eBPF objects (internal/app/ebpf/*.o, the same
# sources as the baseline's) are copied into the tree when there are any:
# the Go build embeds them.
set -eu
DEST=${1:?usage: go_source.sh <dest dir>}
REF=${VEER_GO_REF:-d136a63c80431695fff77fffbe647f11cfa232a1}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../../.." && pwd)

if [ -d "$DEST" ] && [ -n "$(ls -A "$DEST")" ]; then
	echo "go_source.sh: $DEST is not empty" >&2
	exit 1
fi
mkdir -p "$DEST"

if [ -n "${VEER_GO_SRC:-}" ]; then
	[ -f "$VEER_GO_SRC/go.mod" ] || { echo "go_source.sh: VEER_GO_SRC=$VEER_GO_SRC has no go.mod" >&2; exit 1; }
	(cd "$VEER_GO_SRC" && tar --exclude=./.git --exclude=./node_modules -cf - .) | tar -xf - -C "$DEST"
else
	if ! git -C "$REPO" cat-file -e "$REF^{commit}" 2>/dev/null; then
		echo "go_source.sh: fetching $REF from origin" >&2
		git -C "$REPO" fetch --quiet --depth 1 origin "$REF"
	fi
	git -C "$REPO" archive "$REF" | tar -xf - -C "$DEST"
fi
[ -f "$DEST/go.mod" ] || { echo "go_source.sh: no go.mod in the Go tree" >&2; exit 1; }

for object in "$REPO"/internal/app/ebpf/*.o; do
	[ -f "$object" ] || continue
	cp -p "$object" "$DEST/internal/app/ebpf/"
done
