#!/usr/bin/env sh
# Build veer_kfuncs.ko in this directory for the kernel tree in KDIR.
# Shared by scripts/build-kernel-module.sh and `veer kfuncs build`, which runs
# it from a private copy of the source embedded in the Veer binary.
set -eu
MODULE_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
: "${KDIR:=/lib/modules/$(uname -r)/build}"
[ -f "$KDIR/Makefile" ] || { echo "matching kernel headers are required: $KDIR" >&2; exit 1; }
# Header trees for different distro flavours can share relative compiler paths
# and older timestamps. Kbuild may otherwise reuse a previous kernel's objects.
make -C "$MODULE_DIR" KDIR="$KDIR" clean
make -C "$MODULE_DIR" KDIR="$KDIR"
# Some distro header packages omit the vmlinux ELF and kbuild skips module
# BTF. For a native build, the running kernel supplies the exact base BTF.
# Never regenerate BTF that kbuild already emitted: that changes resolved IDs.
module="$MODULE_DIR/veer_kfuncs.ko"
# Debian headers can report the upstream version from `make kernelrelease`.
# The actual module vermagic identifies the distribution kernel ABI.
release=$(modinfo -F vermagic "$module" | awk '{print $1}')
case "$release" in ''|*[!a-zA-Z0-9._+-]*) echo "invalid kernel release" >&2; exit 1 ;; esac
if ! readelf -S "$module" | grep -q '\.BTF '; then
    # A DKMS build for a kernel that has not booted yet may have no BTF of
    # that kernel: it only checks that the source compiles there, and Veer
    # builds the module again once the kernel runs (docs/KERNEL.md).
    if [ "${VEER_KFUNCS_SKIP_BTF:-}" = 1 ]; then
        echo "veer_kfuncs.ko built without BTF for $release: its kfuncs cannot register" >&2
        exit 0
    fi
    if [ -z "${VMLINUX_BTF:-}" ]; then
        [ "$release" = "$(uname -r)" ] || {
            echo "cross-kernel BTF generation requires matching VMLINUX_BTF" >&2; exit 1;
        }
        VMLINUX_BTF=/sys/kernel/btf/vmlinux
    fi
    [ -r "$VMLINUX_BTF" ] || { echo "matching base kernel BTF is required" >&2; exit 1; }
    tool_version=$(printf '%s\n' "$release" | cut -d . -f 1,2)
    resolver=${RESOLVE_BTFIDS:-}
    for candidate in "$resolver" "$KDIR/tools/bpf/resolve_btfids/resolve_btfids" \
        /usr/lib/linux-kbuild-"$tool_version"*/tools/bpf/resolve_btfids/resolve_btfids \
        /usr/src/linux-kbuild-"$tool_version"*/tools/bpf/resolve_btfids/resolve_btfids
    do
        if [ -x "$candidate" ]; then resolver=$candidate; break; fi
    done
    if [ -z "$resolver" ] || [ ! -x "$resolver" ]; then
        echo "matching kernel resolve_btfids tool is required (set RESOLVE_BTFIDS for a kernel source build)" >&2; exit 1;
    fi
    # Resolve in an isolated directory so old sidecars from a previous build
    # cannot be mistaken for this invocation's output. Older resolvers patch
    # the ELF in place; newer ones emit both sections as separate files.
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT INT TERM
    resolved="$work/veer_kfuncs.ko"
    cp "$module" "$resolved"
    # pahole adds the section with llvm-objcopy unless told otherwise; kbuild
    # hands it the kernel's objcopy the same way, so hosts need no LLVM.
    LLVM_OBJCOPY="${LLVM_OBJCOPY:-objcopy}" pahole -J --btf_base "$VMLINUX_BTF" "$resolved"
    "$resolver" -b "$VMLINUX_BTF" "$resolved"
    if [ -f "$resolved.BTF" ]; then
        [ -f "$resolved.BTF_ids" ] || { echo "resolver omitted .BTF_ids output" >&2; exit 1; }
        objcopy --update-section ".BTF=$resolved.BTF" \
            --update-section ".BTF_ids=$resolved.BTF_ids" "$resolved"
    fi
    install -m 0644 "$resolved" "$module"
fi
