#!/bin/sh
# Builds the 4g-2 VM kit (docs/riir/phase4.md §11) on the development host:
# the static x86_64 musl inputs of the kernel-load-matrix, platform-vm and
# optional-kernel-module jobs, a tree of this checkout, and the kit script
# (qemu_matrix_vm.sh), into <out>. Copy <out> to the VM and run
# `sh <out>/qemu_matrix_vm.sh setup` there (see that script).
#
# usage: qemu_matrix_build.sh <out>
# <out> gets:
#   veer.gz             the Rust veer as release.sh builds it for every
#                       distribution (cargo zigbuild --release --target
#                       x86_64-unknown-linux-musl -p veer), without LTO as the
#                       gates build it: platform-vm's --binary
#   veer-kfuncs.gz      the same with --features veer_kfuncs: optional-kernel-module
#   veer-app-plain.gz   veer-app library test binary (debug, debug info
#                       stripped): kernel-load-matrix and platform-vm
#   veer-app-kfuncs.gz  the same with --features veer_kfuncs: optional-kernel-module
#   loader.gz           veer-ebpf's veer-kfuncs-test-loader (release)
#   driver.test.gz      the Go black-box driver (go_driver_build.sh, linux/amd64,
#                       built from the Go baseline: go_source.sh)
#   tree.tgz            this checkout's files the jobs read (working tree, so
#                       uncommitted changes count), the core eBPF objects, and
#                       the x86_64 gnu and musl plugin libraries and workers
#   qemu_matrix_vm.sh, SHA256SUMS
# The binaries embed internal/app/ebpf/*.o and internal/app/pluginworker/
# of this checkout: build them first (scripts/build-ebpf.sh, release.sh or
# build-native-plugins.sh x86_64-linux-gnu x86_64-linux-musl).
# QEMU_KIT_ARTIFACTS=<release.sh clone> takes the plugin libraries and the
# workers of the tree from there instead of this checkout.
# Needs cargo with cargo-zigbuild and the x86_64-unknown-linux-musl target,
# go (GOTOOLCHAIN, default go1.26.11), git, patch, python3, tar and gzip; on
# Windows source scripts/riir/env.sh first.
set -eu
OUT=$1
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../../.." && pwd)
ART=${QEMU_KIT_ARTIFACTS:-$REPO}
TARGET=x86_64-unknown-linux-musl
cd "$REPO"
case "${CARGO_TARGET_DIR:-}" in
'') target_dir=$REPO/target ;;
/*) target_dir=$CARGO_TARGET_DIR ;;
*) target_dir=$REPO/$CARGO_TARGET_DIR ;;
esac
# rust-objcopy of the toolchain strips on any host; else binutils' objcopy.
# shellcheck disable=SC2012 # a glob over the toolchain's own files
objcopy=$(ls "$(rustc --print sysroot)"/lib/rustlib/*/bin/rust-objcopy* 2>/dev/null | head -n 1)
[ -n "$objcopy" ] || objcopy=objcopy
log=$OUT/build.log
: > "$log"

# test_binary <features>: the veer-app library test executable (cargo's JSON messages).
test_binary() {
	# shellcheck disable=SC2086 # the feature arguments, split on purpose
	cargo-zigbuild test --locked --no-run --lib --target "$TARGET" -p veer-app $1 --message-format=json-render-diagnostics 2>>"$log" |
		python3 -c 'import json, sys
found = [m["executable"] for m in (json.loads(l) for l in sys.stdin if l.startswith("{"))
         if m.get("reason") == "compiler-artifact" and m.get("executable") and m.get("profile", {}).get("test")]
print(found[-1] if found else "")'
}

echo "== veer-app test binaries"
for variant in plain kfuncs; do
	features=
	[ "$variant" = kfuncs ] && features="--features veer_kfuncs"
	built=$(test_binary "$features")
	[ -n "$built" ] || { echo "cargo did not report the veer-app test binary ($variant); see $log" >&2; exit 1; }
	"$objcopy" --strip-debug "$built" "$OUT/veer-app-$variant"
done
echo "== veer (release, LTO off), plain and kfuncs"
for variant in plain kfuncs; do
	features=
	[ "$variant" = kfuncs ] && features="--features veer_kfuncs"
	# shellcheck disable=SC2086
	CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
		cargo zigbuild --locked --release --target "$TARGET" -p veer $features >>"$log" 2>&1
	name=veer
	[ "$variant" = kfuncs ] && name=veer-kfuncs
	cp "$target_dir/$TARGET/release/veer" "$OUT/$name"
done
echo "== loader"
cargo zigbuild --locked --release --target "$TARGET" -p veer-ebpf --bin veer-kfuncs-test-loader >>"$log" 2>&1
cp "$target_dir/$TARGET/release/veer-kfuncs-test-loader" "$OUT/loader"
echo "== Go driver"
GOOS=linux GOARCH=amd64 GOTOOLCHAIN=${GOTOOLCHAIN:-go1.26.11} sh "$HERE/go_driver_build.sh" "$OUT/driver.test" >>"$log" 2>&1

echo "== tree"
stage=$OUT/stage
rm -rf "$stage"
mkdir -p "$stage/tree"
# Tracked and new files as they are in the working tree (deleted ones left out).
# Cargo.toml: the driver finds the tree's root by it (blackbox_driver.patch).
git ls-files --cached --others --exclude-standard -- Cargo.toml bootstrap.sh deploy.sh config.example.json \
	package.json scripts plugins sdk internal/app kernel crates/veer-app/tests/gocompat |
	while IFS= read -r file; do [ -f "$file" ] && printf '%s\n' "$file"; done |
	tar -T - -cf - | tar -xf - -C "$stage/tree"
cp -p internal/app/ebpf/*.o "$stage/tree/internal/app/ebpf/"
for lib in "$ART"/plugins/*/lib; do
	[ -d "$lib" ] || continue
	id=$(basename "$(dirname "$lib")")
	for triple in x86_64-linux-gnu x86_64-linux-musl; do
		[ -d "$lib/$triple" ] || continue
		mkdir -p "$stage/tree/plugins/$id/lib"
		cp -r "$lib/$triple" "$stage/tree/plugins/$id/lib/"
	done
done
for triple in x86_64-linux-gnu x86_64-linux-musl; do
	mkdir -p "$stage/tree/internal/app/pluginworker/$triple"
	cp "$ART/internal/app/pluginworker/$triple/veer-plugin-worker" "$stage/tree/internal/app/pluginworker/$triple/"
done
(cd "$stage" && tar -czf "$OUT/tree.tgz" tree)
rm -rf "$stage"

for name in veer veer-kfuncs veer-app-plain veer-app-kfuncs loader driver.test; do
	gzip -f "$OUT/$name"
done
cp "$HERE/qemu_matrix_vm.sh" "$OUT/"
(cd "$OUT" && sha256sum tree.tgz qemu_matrix_vm.sh ./*.gz | sed 's|\([ *]\)\./|\1|' > SHA256SUMS)
ls -l "$OUT"
