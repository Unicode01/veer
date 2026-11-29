#!/usr/bin/env sh
set -eu

# The source build of bootstrap.sh on one supported distribution, in a
# disposable container of its image (plugin-release.yml platform-build):
#   1. bootstrap's build dependencies from the distribution and the
#      installer behaviour tests (verify-platform-behavior.py);
#   2. the Rust toolchain a source build installs (bootstrap's own
#      installer, as with VEER_INSTALL_RUST=1: rustup with this host's
#      triple, cargo-zigbuild, zig), then release.sh amd64 without the
#      plugin bundle and SDK: the eBPF objects with the distribution's clang
#      and headers, both plugin workers and the static veer binary;
#   3. that static binary started on the image: version, help, and plugin
#      preflight reporting the embedded worker of this host's libc;
#   4. the distribution-sensitive checks: BPF headers against the system's
#      weak __always_inline macro, and the Rust ports of the Go tests the Go
#      build ran here (command fallbacks of the TPROXY routing setup, the
#      host mount namespace operation, plugin compatibility rules).
# VEER_PLATFORM_BINARY=<path> checks that binary (a release asset) instead
# of building one: steps 1, 3 and the header check, without a toolchain.

# Run only inside disposable CI containers; use the real bootstrap package lists.
[ "${VEER_PLATFORM_TEST_CONTAINER:-}" = 1 ] || { echo 'requires a disposable platform test container' >&2; exit 1; }
. /etc/os-release
# The archived minimum-version fixture is for compatibility, not security support.
# archive.debian.org holds bullseye and bullseye-security frozen after LTS ended,
# so main and security stay consistent; snapshot.debian.org timed out on
# individual packages for days.
if [ "$ID" = debian ] && [ "$VERSION_ID" = 11 ]; then
    printf '%s\n' \
        'deb [check-valid-until=no] http://archive.debian.org/debian/ bullseye main' \
        'deb [check-valid-until=no] http://archive.debian.org/debian-security/ bullseye-security main' \
        > /etc/apt/sources.list
fi
case "$ID" in
    debian|ubuntu)
        apt-get update
        apt-get install -y --no-install-recommends bash python3
        ;;
    alpine) apk add --no-cache bash python3 ;;
    *) dnf install -y bash python3 ;;
esac

mkdir -p /work/veer
cp -R /src/. /work/veer/
cd /work/veer
python3 scripts/verify-platform-behavior.py --library bootstrap > /work/bootstrap-functions.sh
bash -c '. /work/bootstrap-functions.sh; FORWARD_SKIP_DEPS=0; require_supported_distro; install_system_deps build; require_runtime_tools; require_build_tools'
python3 scripts/verify-platform-behavior.py

# The BPF headers force inlining even where the system headers define a weak
# __always_inline (Go TestEBPFInlineHeadersOverrideWeakSystemMacro): an
# inlined helper leaves no function of its own in the object.
for header in internal/app/ebpf/include/bpf_helpers.h plugins/include/veer_plugin_helpers.h; do
    printf '%s\n' \
        '#define __always_inline inline' \
        "#include \"/work/veer/$header\"" \
        'static __always_inline int veer_inline_fixture(int value) { return value + 1; }' \
        'SEC("classifier/test") int veer_inline_entry(struct __sk_buff *skb) { return veer_inline_fixture(skb->len); }' \
        > /work/inline.c
    clang -O0 -target bpf -I/usr/include/x86_64-linux-gnu -S /work/inline.c -o /work/inline.s
    if grep -q '^veer_inline_fixture:' /work/inline.s; then
        echo "$header: a weak system macro prevented forced BPF inlining" >&2
        exit 1
    fi
    grep -q '^veer_inline_entry:' /work/inline.s || { echo "$header: the fixture has no entry program" >&2; exit 1; }
done
echo "BPF headers force inlining against the system headers"

if [ -n "${VEER_PLATFORM_BINARY:-}" ]; then
    binary=$VEER_PLATFORM_BINARY
    kernel_helper=
else
    # As bootstrap's source build with VEER_INSTALL_RUST=1, into
    # /work/bootstrap/rust; then release.sh as build_release calls it.
    bash -c '
        set -eu
        . /work/bootstrap-functions.sh
        eval "$(grep -E "^FORWARD_(RUST_MIN_VERSION|CARGO_ZIGBUILD_VERSION|ZIG_VERSION|ZIG_SHA256|ZIG_BASE_URL)=" bootstrap.sh)"
        GOARCH=amd64
        FORWARD_WORKDIR=/work/bootstrap
        FORWARD_RUST_ROOT=/work/bootstrap/rust
        FORWARD_GO_REGION=global
        FORWARD_GO_EFFECTIVE_REGION=
        mkdir -p "$FORWARD_RUST_ROOT"
        FORWARD_RUST_MISSING=$(missing_rust_tools)
        FORWARD_RUST_INSTALL=1
        if [ -n "$FORWARD_RUST_MISSING" ]; then
            install_rust_toolchain
        fi
        prepare_rust_build_env
        VEER_BUILD_PLUGIN_BUNDLE=0 VEER_BUILD_PLUGIN_SDK=0 bash ./release.sh amd64
        # The Rust ports of the Go tests this check ran with the Go build.
        cargo test --locked -p veer-sys --lib -- tproxysetup::tests::ensure_routing
        cargo test --locked -p veer-app --lib -- \
            plugin_control_mountns_linux::tests::plugin_host_mount_namespace_operation \
            plugin_compatibility::tests::check_plugin_compatibility
    '
    binary=/work/veer/veer-linux-amd64
    kernel_helper=false
fi

# The static binary on this image.
python3 - "$binary" <<'PY'
import struct
import sys

with open(sys.argv[1], "rb") as f:
    data = f.read(1 << 20)
if data[:4] != b"\x7fELF" or data[4] != 2:
    raise SystemExit(f"{sys.argv[1]}: not a 64-bit ELF file")
phoff, = struct.unpack_from("<Q", data, 0x20)
phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
for i in range(phnum):
    p_type, = struct.unpack_from("<I", data, phoff + i * phentsize)
    if p_type == 3:
        raise SystemExit(f"{sys.argv[1]}: dynamically linked (PT_INTERP); the release binary must be static")
print(f"{sys.argv[1]}: static")
PY
"$binary" version
"$binary" version --json > /work/version.json
grep -q '"platform": "linux/amd64"' /work/version.json
[ -z "$kernel_helper" ] || grep -q "\"kernel_helper\": $kernel_helper" /work/version.json
"$binary" help > /dev/null
# The embedded plugin worker of this host's libc (glibc, or musl on Alpine).
triple=x86_64-linux-gnu
for loader in /lib/ld-musl-*.so.1; do
    [ -e "$loader" ] && triple=x86_64-linux-musl
done
mkdir -p /work/preflight
printf '{"plugins_enabled": true}\n' > /work/preflight/config.json
"$binary" plugin preflight --json --install-dir /work/preflight > /work/preflight.json
grep -q "\"host_triple\": \"$triple\"" /work/preflight.json
grep -q '"worker": true' /work/preflight.json || { cat /work/preflight.json >&2; echo "no embedded plugin worker for $triple" >&2; exit 1; }
echo "veer starts on $PRETTY_NAME with the $triple plugin worker"
