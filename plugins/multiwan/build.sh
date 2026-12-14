#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")"
: "${BPF_CLANG:=clang}"
# BPF v1, matching scripts/build-ebpf.sh and plugins/vpn_core/build.sh so older
# kernels accept the object without requiring v3 instructions.
: "${BPF_CPU:=v1}"
: "${BPF_EXTRA_CFLAGS:=}"

# shellcheck disable=SC2086
"$BPF_CLANG" -O2 -g -target bpf -mcpu="$BPF_CPU" $BPF_EXTRA_CFLAGS -c multiwan_steer.bpf.c -o multiwan_steer.o
if command -v llvm-strip >/dev/null 2>&1; then
    llvm-strip -g multiwan_steer.o
fi
echo "built multiwan_steer.o"
