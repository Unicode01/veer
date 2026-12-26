#!/usr/bin/env sh
set -eu

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
: "${BPF_CLANG:=clang}"
: "${BPF_EXTRA_CFLAGS:=}"
# The objects are verified as BPF v1, the default of clang up to 19. Newer
# clang defaults to v3: 5.10 rejects its atomics, and the code it emits for
# the larger programs no longer passes the 5.15.0-25 verifier.
: "${BPF_CPU:=v1}"

target_arch() {
	case "$(uname -m)" in
		x86_64|amd64) printf '%s\n' x86 ;;
		aarch64|arm64) printf '%s\n' arm64 ;;
		armv7*|armv6*|armhf|arm) printf '%s\n' arm ;;
		riscv64) printf '%s\n' riscv ;;
		s390x) printf '%s\n' s390 ;;
		ppc64le) printf '%s\n' powerpc ;;
		*) printf '%s\n' x86 ;;
	esac
}

arch_include_flags() {
	seen=""
	add_include_dir() {
		dir=$1
		if [ -n "$dir" ] && [ -d "$dir" ]; then
			case " $seen " in
				*" $dir "*) ;;
				*)
					seen="$seen $dir"
					printf '%s\n' "-I$dir"
					;;
			esac
		fi
	}

	if command -v gcc >/dev/null 2>&1; then
		triplet=$(gcc -dumpmachine 2>/dev/null || true)
		add_include_dir "/usr/include/$triplet"
	fi
	if command -v cc >/dev/null 2>&1; then
		triplet=$(cc -dumpmachine 2>/dev/null || true)
		add_include_dir "/usr/include/$triplet"
	fi
	if command -v "$BPF_CLANG" >/dev/null 2>&1; then
		triplet=$("$BPF_CLANG" -print-multiarch 2>/dev/null || true)
		add_include_dir "/usr/include/$triplet"
	fi
	case "$(uname -m)" in
		x86_64|amd64) add_include_dir /usr/include/x86_64-linux-gnu ;;
		aarch64|arm64) add_include_dir /usr/include/aarch64-linux-gnu ;;
		armv7*|armv6*|armhf|arm) add_include_dir /usr/include/arm-linux-gnueabihf ;;
		riscv64) add_include_dir /usr/include/riscv64-linux-gnu ;;
		s390x) add_include_dir /usr/include/s390x-linux-gnu ;;
		ppc64le) add_include_dir /usr/include/powerpc64le-linux-gnu ;;
	esac
}

build_core() {
	src=$1
	out=$2
	shift 2
	# arch_include_flags and BPF_EXTRA_CFLAGS intentionally expand to argument lists.
	# shellcheck disable=SC2046,SC2086
	"$BPF_CLANG" -O2 -g -target bpf -mcpu="$BPF_CPU" -D__TARGET_ARCH_"$(target_arch)" -I"$EBPF_DIR/include" $(arch_include_flags) $BPF_EXTRA_CFLAGS "$@" -c "$src" -o "$out"
	if command -v llvm-strip >/dev/null 2>&1; then
		# Also the local branch labels clang leaves in the symbol table
		# (LBB*: 17664 of them in the TC object, 0.55 MB of its 3.5 MB). No
		# relocation names them (llvm-strip refuses to remove a symbol one
		# does) and the loader reads only programs, maps and sections, so the
		# instructions the kernel gets stay byte for byte the same.
		if ! llvm-strip -g --wildcard --strip-symbol='LBB*' "$out"; then
			printf 'warning: %s keeps its LBB* symbols\n' "$out" >&2
			llvm-strip -g "$out" || true
		fi
	fi
	printf 'built %s\n' "$out"
}

EBPF_DIR="$ROOT_DIR/internal/app/ebpf"
build_core "$EBPF_DIR/forward-tc-bpf.c" "$EBPF_DIR/forward-tc-bpf.o"
build_core "$EBPF_DIR/forward-xdp-bpf.c" "$EBPF_DIR/forward-xdp-bpf.o"
build_core "$EBPF_DIR/plugin-xdp-dispatcher-bpf.c" "$EBPF_DIR/plugin-xdp-dispatcher-bpf.o"
build_core "$EBPF_DIR/drop-watch-bpf.c" "$EBPF_DIR/drop-watch-bpf.o"
