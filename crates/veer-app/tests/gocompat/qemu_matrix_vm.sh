#!/bin/sh
# The 4g-2 VM kit (docs/riir/phase4.md §11): runs the three QEMU and kernel
# jobs of plugin-release.yml the way CI runs them, against the Rust build,
# on a disposable Debian VM with /dev/kvm (nested KVM), as root, from the
# prebuilt inputs qemu_matrix_build.sh made (this script's directory: tree.tgz,
# the binaries as .gz, SHA256SUMS). Nothing is built with cargo or go here.
#
# usage: qemu_matrix_vm.sh <command>
#   setup              check the tools and the kit, unpack the tree and the
#                      binaries, build the bundled plugins' eBPF objects with
#                      this host's clang, and fetch what the CI scripts would
#                      download (the pinned distribution kernels, the alpine
#                      and rocky cloud images, Mihomo and sing-box; resumable,
#                      checksums as the scripts pin them)
#   kernel-load        kernel-load-matrix: verify-kernel-load-matrix.py, every
#                      pinned kernel in QEMU and --host (this kernel, in the
#                      root test wrapper)
#   qemu alpine|rocky  platform-vm: verify-qemu-platform.py <profile>
#   kmod [PHASE...]    optional-kernel-module: verify-kernel-module.sh, one
#                      invocation per phase as CI's steps run it (default all:
#                      build packets-bpf load module packets-kfuncs packets-veer
#                      wireguard vpn, stopping at the first failure; unload
#                      always runs last)
#   all                kernel-load, qemu alpine, qemu rocky, kmod
#   status             the results so far
#   clean              unload veer_kfuncs if loaded, remove the work directory
#                      and the scripts' leftovers
# Every step logs to <work>/logs/<step>.log and prints PASS or FAIL; the
# results collect in <work>/logs/results.txt. VEER_KIT_WORK names the work
# directory (default /root/veer-kit-work; it needs about 4 GB);
# VEER_KIT_FETCH=0 makes setup list the downloads without fetching them.
set -u

KIT=$(cd "$(dirname "$0")" && pwd)
W=${VEER_KIT_WORK:-/root/veer-kit-work}
T=$W/tree
B=$W/bin
C=$W/cache
L=$W/logs
cmd=${1:-}
[ $# -gt 0 ] && shift

[ "$(id -u)" = 0 ] || { echo "qemu_matrix_vm.sh: run as root" >&2; exit 2; }
mkdir -p "$L"

# The host's network state, as the wrapper prints it.
host_state() {
	echo "host $1: links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] default=[$(ip route show default | sed 's/\(via\|src\) [^ ]*/\1 <addr>/g' | tr '\n' ' ')] rules=$(ip rule | wc -l) netns=[$(ip netns list | tr '\n' ' ')] veer_kfuncs=$([ -d /sys/module/veer_kfuncs ] && echo loaded || echo absent)"
}

# run_step NAME COMMAND...: the command's output in logs/NAME.log, PASS or
# FAIL with its time, the result in logs/results.txt.
run_step() {
	name=$1
	shift
	log=$L/$name.log
	started=$(date +%s)
	echo "==> $(date -u +%T) $name (log: $log)"
	{
		host_state before
		"$@"
		code=$?
		host_state after
		exit $code
	} > "$log" 2>&1 &
	pid=$!
	tail -n +1 -f "$log" --pid="$pid" 2>/dev/null &
	tailer=$!
	wait "$pid"
	code=$?
	sleep 1
	kill "$tailer" 2>/dev/null
	wait "$tailer" 2>/dev/null
	elapsed=$(( $(date +%s) - started ))
	if [ "$code" = 0 ]; then
		result="PASS $name ${elapsed}s"
	else
		result="FAIL $name ${elapsed}s (exit $code, log $log)"
	fi
	echo "$(date -u +%FT%TZ) $result" >> "$L/results.txt"
	echo "==> $result"
	return "$code"
}

need() {
	missing=
	for command in "$@"; do
		command -v "$command" >/dev/null 2>&1 || missing="$missing $command"
	done
	[ -z "$missing" ] || { echo "missing commands:$missing" >&2; return 1; }
}

# fetch FILE SHA256|ALGORITHM:SUM URL...: a resumable download, checked; the
# next URL when one fails or the sum does not match.
fetch() {
	file=$1 sum=$2
	shift 2
	algorithm=sha256
	case "$sum" in *:*) algorithm=${sum%%:*}; sum=${sum#*:} ;; esac
	check() { [ -f "$file" ] && [ "$("${algorithm}sum" "$file" | cut -d' ' -f1)" = "$sum" ]; }
	if check; then
		echo "cached: $file"
		return 0
	fi
	for url in "$@"; do
		echo "download $url"
		attempt=0
		while [ "$attempt" -lt 5 ]; do
			attempt=$((attempt + 1))
			curl -fL -C - --retry 10 --retry-all-errors --retry-delay 5 --connect-timeout 30 -o "$file" "$url" && break
			echo "curl failed (attempt $attempt); resuming"
			sleep 5
		done
		if check; then
			echo "ok: $file ($(du -h "$file" | cut -f1), $algorithm $sum)"
			return 0
		fi
		echo "$file: no file or a checksum mismatch from $url"
		rm -f "$file"
	done
	return 1
}

setup() {
	need qemu-system-x86_64 qemu-img genisoimage busybox dpkg-deb curl ssh scp ssh-keygen openssl \
		python3 clang make gcc pahole insmod rmmod modinfo iperf3 ethtool wg tcpdump ip unshare flock \
		setsid systemd-run sha256sum sha512sum gzip tar || return 1
	[ -w /dev/kvm ] || echo "warning: no writable /dev/kvm: the guests would run under TCG (slow)"
	[ -d "/lib/modules/$(uname -r)/build" ] || { echo "no kernel headers for $(uname -r)" >&2; return 1; }
	(cd "$KIT" && sha256sum -c SHA256SUMS) || return 1
	rm -rf "$T" "$B"
	mkdir -p "$W" "$B" "$C/kernels" "$C/images" "$C/cores" "$W/tmp"
	tar -xzf "$KIT/tree.tgz" -C "$W" || return 1
	for name in veer veer-kfuncs veer-app-plain veer-app-kfuncs loader driver.test; do
		gunzip -c "$KIT/$name.gz" > "$B/$name" && chmod 755 "$B/$name" || return 1
	done
	# A tarball made on Windows has no exec bits; the driver checks that the
	# core objects are newer than their sources.
	chmod 755 "$T"/internal/app/pluginworker/*/veer-plugin-worker
	touch "$T"/internal/app/ebpf/*.o
	echo "clang: $(clang --version | head -n 1)"
	(cd "$T" && sh scripts/build-plugin-ebpf.sh) || return 1
	ls -l "$T"/plugins/*/*.o
	ls -l "$B"
	# What the CI scripts download, fetched once into the cache.
	python3 - "$T/scripts" > "$W/downloads.txt" <<'EOF' || return 1
import importlib.util, sys
from pathlib import Path
def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), Path(sys.argv[1]) / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
for name, (filename, sha, sources) in load("verify-kernel-load-matrix.py").KERNELS.items():
    print("kernel", filename, "sha256:" + sha, *[source + filename for source in sources])
for name, (url, algorithm, expected) in load("verify-qemu-platform.py").IMAGES.items():
    print("image", url.rsplit("/", 1)[-1], algorithm + ":" + expected, url)
EOF
	# verify-vpn-cores.sh's two cores (its URLs and SHA-256 sums).
	for core in mihomo.gz sing-box.tar.gz; do
		url=$(grep -o "https://github.com/[^']*" "$T/scripts/verify-vpn-cores.sh" | grep -F "$(echo "$core" | cut -d. -f1)" | head -n 1)
		sha=$(sed -n "s/.*'\([0-9a-f]\{64\}\)  $core'.*/\1/p" "$T/scripts/verify-vpn-cores.sh")
		echo "core $core sha256:$sha $url" >> "$W/downloads.txt"
	done
	cat "$W/downloads.txt"
	if [ "${VEER_KIT_FETCH:-1}" != 1 ]; then
		# The sizes the servers report (HEAD requests only).
		while read -r kind file sum urls; do
			# shellcheck disable=SC2086 # the URLs
			for url in $urls; do
				size=$(curl -sIL --max-time 30 "$url" | tr -d '
' | awk 'tolower($1) == "content-length:" { n = $2 } END { print n }')
				echo "size: $kind $file ${size:-unknown} bytes from $url"
			done
		done < "$W/downloads.txt"
		echo "VEER_KIT_FETCH=${VEER_KIT_FETCH}: nothing fetched"
		return 0
	fi
	while read -r kind file sum urls; do
		case "$kind" in
		kernel) dir=$C/kernels ;;
		image) dir=$C/images ;;
		core) dir=$C/cores ;;
		*) continue ;;
		esac
		# shellcheck disable=SC2086 # the URLs
		fetch "$dir/$file" "$sum" $urls || return 1
	done < "$W/downloads.txt"
	gzip -dc "$C/cores/mihomo.gz" > "$W/mihomo" && chmod 755 "$W/mihomo" || return 1
	tar -xzf "$C/cores/sing-box.tar.gz" -O --wildcards '*/sing-box' > "$W/sing-box" && chmod 755 "$W/sing-box" || return 1
	df -h "$W" /tmp
}

kernel_load() {
	cd "$T" && env TMPDIR="$W/tmp" python3 scripts/verify-kernel-load-matrix.py --test-binary "$B/veer-app-plain" --host \
		--cache "$C/kernels" --output "$L/kernel-load-output"
}

qemu() {
	cd "$T" && env TMPDIR="$W/tmp" python3 scripts/verify-qemu-platform.py "$1" --binary "$B/veer" \
		--test-binary "$B/veer-app-plain" --driver "$B/driver.test" --cache "$C/images" --output "$L/platform-vm-$1"
}

kmod_phase() {
	cd "$T" && env VEER_KMOD_WORK="$W/kmod" VEER_KMOD_PREBUILT=1 \
		VEER_KMOD_VEER="$B/veer-kfuncs" VEER_KMOD_LOADER="$B/loader" \
		VEER_KMOD_APP_TEST="$B/veer-app-kfuncs" VEER_KMOD_GO_DRIVER="$B/driver.test" \
		VEER_TEST_MIHOMO="$W/mihomo" VEER_TEST_SING_BOX="$W/sing-box" \
		sh scripts/verify-kernel-module.sh "$1"
}

kmod() {
	phases=${*:-build packets-bpf load module packets-kfuncs packets-veer wireguard vpn}
	failed=0
	for phase in $phases; do
		[ "$phase" = unload ] && continue
		run_step "kmod-$phase" kmod_phase "$phase" || { failed=1; break; }
	done
	# As CI's unload step (if: always()).
	if [ -d /sys/module/veer_kfuncs ]; then
		run_step kmod-unload kmod_phase unload || failed=1
	fi
	run_step kmod-dmesg sh -c 'dmesg | tail -n 200' || true
	return "$failed"
}

case "$cmd" in
setup) run_step setup setup ;;
kernel-load) run_step kernel-load kernel_load ;;
qemu)
	case "${1:-}" in
	alpine|rocky) run_step "qemu-$1" qemu "$1" ;;
	*) echo "usage: qemu_matrix_vm.sh qemu alpine|rocky" >&2; exit 2 ;;
	esac
	;;
kmod) kmod "$@" ;;
all)
	status=0
	run_step kernel-load kernel_load || status=1
	run_step qemu-alpine qemu alpine || status=1
	run_step qemu-rocky qemu rocky || status=1
	kmod || status=1
	cat "$L/results.txt"
	exit $status
	;;
status) cat "$L/results.txt" 2>/dev/null; host_state now ;;
clean)
	if [ -d /sys/module/veer_kfuncs ]; then rmmod veer_kfuncs || echo "veer_kfuncs is still loaded"; fi
	rm -rf "$W" /tmp/veer-kmod.* /tmp/veer-kernel-load-* /tmp/veer-kernel-load-host-* /tmp/veer-qemu-* /tmp/veer-vpn-cores.* \
		/tmp/veer-kfuncs-packets-* /tmp/veer-gate.*
	for dir in /dev/shm/bpffs-*; do [ -d "$dir" ] && rmdir "$dir" 2>/dev/null; done
	ls -d /tmp/veer-* /dev/shm/bpffs-* 2>/dev/null && echo "leftovers above"
	host_state now
	;;
*)
	sed -n '2,31p' "$0"
	exit 2
	;;
esac
