#!/usr/bin/env bash
# Builds a veer with only the parts asked for (docs/EDITIONS.md). Without
# options: the embedded edition, one static binary with no panel, no plugin
# host, no SQLite, no userspace forwarding, no sites and no XDP, with the
# router plugins linked in, compiled with the embedded profile of Cargo.toml
# (panic=abort, opt-level z).
#
# Usage: scripts/build-edition.sh [options]
#   --arch amd64|arm64       the target (default: this host's)
#   --plugins "id id ..."    the linked plugins, "all" or "none"
#                            (default: "wan_core lan_core pppoe_client")
#   --webui                  with the panel
#   --no-net-api             without the management API over TCP: no HTTPS,
#                            sign-in or sessions; managed with the veer
#                            commands through the local socket only
#   --plugin-host            with installable plugins; their worker comes from
#                            scripts/build-native-plugins.sh
#   --sqlite                 with SQLite instead of the file store
#   --userspace-forward      with the worker processes that forward what the
#                            kernel dataplane does not carry
#   --sites                  with the HTTP, TLS and QUIC proxy of the sites
#   --xdp                    with the XDP engine and the plugin hooks at XDP
#                            (a linked firewall turns it on)
#   --managed-net            with managed networks, reservations and IPv6
#                            assignments (a linked lan_core turns it on)
#   --kfuncs                 with the optional kernel module's helper
#   --line-info              keep the source lines in the eBPF objects, for
#                            readable verifier errors (5 MB)
#   --gzip-ebpf              store the eBPF objects as gzip, unpacked each
#                            time an engine is built: 2.7 MB smaller (xz of
#                            the binary 0.3 MB larger), about 12 ms and
#                            3.3 MB of memory per engine build
#   --unwind                 the release profile (unwind, opt-level s), as
#                            the full edition: a panic in a request fails
#                            that request instead of ending the process;
#                            about 5 MB larger
#   --skip-ebpf              use the eBPF objects that are there
#   --output FILE            default: veer-embedded-linux-<arch>
#
# Needs cargo with the target <arch>-unknown-linux-musl, cargo-zigbuild and
# zig (0.15.2, as release.sh), and clang for the eBPF objects.
# VEER_EBPF_OBJECT_DIR: where veer's own objects are read from (a relative
# path counts from the directory this script is started in).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=/dev/null
. "$ROOT/scripts/rust-env.sh"

die() {
    echo "build-edition.sh: $*" >&2
    exit 1
}

case "$(uname -m)" in
    aarch64 | arm64) arch=arm64 ;;
    *) arch=amd64 ;;
esac
plugins="wan_core lan_core pppoe_client"
features=()
net_api=1
store="store-fs"
ebpf=1
line_info=0
gzip_ebpf=0
profile=embedded
output=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --arch) arch="${2:?--arch needs a value}"; shift ;;
        --plugins) plugins="${2?--plugins needs a value}"; shift ;;
        --webui) features+=(webui) ;;
        --no-net-api) net_api=0 ;;
        --plugin-host) features+=(plugin-host) ;;
        --sqlite) store="store-sqlite" ;;
        --userspace-forward) features+=(userspace-forward) ;;
        --sites) features+=(sites) ;;
        --xdp) features+=(xdp) ;;
        --managed-net) features+=(managed-net) ;;
        --kfuncs) features+=(veer_kfuncs) ;;
        --line-info) line_info=1 ;;
        --gzip-ebpf) gzip_ebpf=1 ;;
        --unwind) profile=release ;;
        --skip-ebpf) ebpf=0 ;;
        --output) output="${2:?--output needs a value}"; shift ;;
        -h | --help) sed -n '2,/^set -/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        *) die "unknown option $1 (--help lists them)" ;;
    esac
    shift
done
case "$arch" in
    amd64) target=x86_64-unknown-linux-musl ;;
    arm64) target=aarch64-unknown-linux-musl ;;
    *) die "unknown --arch $arch (amd64 or arm64)" ;;
esac
features+=("$store")
if [ "$net_api" = 1 ]; then
    features+=(net-api)
else
    case " ${features[*]} " in
        *" webui "*) die "--webui needs the network API (leave out --no-net-api)" ;;
    esac
fi

# A linked plugin is a plugins directory with a Cargo.toml.
known=()
for manifest in "$ROOT"/plugins/*/Cargo.toml; do
    known+=("$(basename "$(dirname "$manifest")")")
done
case "$plugins" in
    all) plugins="${known[*]}" ;;
    none) plugins="" ;;
esac
for id in $plugins; do
    [ -f "$ROOT/plugins/$id/Cargo.toml" ] || die "no plugin $id (there are: ${known[*]})"
    features+=("plugin-${id//_/-}")
done

# Cargo reads it from a crate's directory.
case "${VEER_EBPF_OBJECT_DIR:-}" in
    '' | /* | [A-Za-z]:[/\\]*) ;;
    *) VEER_EBPF_OBJECT_DIR="$PWD/$VEER_EBPF_OBJECT_DIR" ;;
esac
cd "$ROOT"
if [ "$ebpf" = 1 ]; then
    [ -n "${VEER_EBPF_OBJECT_DIR:-}" ] || sh scripts/build-ebpf.sh
    for id in $plugins; do
        [ ! -f "plugins/$id/build.sh" ] || sh "plugins/$id/build.sh"
    done
fi
export VEER_EBPF_OBJECT_DIR="${VEER_EBPF_OBJECT_DIR:-$ROOT/internal/app/ebpf}"
[ -s "$VEER_EBPF_OBJECT_DIR/forward-tc-bpf.o" ] || die "no eBPF objects in $VEER_EBPF_OBJECT_DIR (leave out --skip-ebpf)"

list="$(IFS=,; echo "${features[*]}")"
echo "==> veer for $target with: $list (profile $profile)"
nonce="$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')"
flags="--remap-path-prefix=$ROOT=veer --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"
VEER_BUILD_NONCE="$nonce" VEER_EBPF_LINE_INFO="$line_info" VEER_EBPF_GZIP="$gzip_ebpf" RUSTFLAGS="$flags ${RUSTFLAGS:-}" \
    cargo zigbuild --locked --profile "$profile" --target "$target" -p veer --no-default-features --features "$list"

target_dir="${CARGO_TARGET_DIR:-$ROOT/target}"
output="${output:-$ROOT/veer-embedded-linux-$arch}"
install -m 0755 "$target_dir/$target/$profile/veer" "$output"
echo "==> $output ($(du -h "$output" | cut -f1))"
