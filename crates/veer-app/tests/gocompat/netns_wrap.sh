#!/bin/sh
# The root test wrapper of phase 4 (docs/riir/phase4.md §10): runs one
# command as root in a private network and mount namespace, the same way on
# the test box (the gocompat runners) and on CI (scripts/verify-plugin-release.sh),
# so root tests and the daemons they start behave the same everywhere.
#
# usage (Linux, root):
#   netns_wrap.sh [options] [--] <command> [args...]
# options:
#   --tag NAME       names the private bpffs (/dev/shm/bpffs-NAME-<pid>)
#                    and the lines printed (default: wrap)
#   --pin-bridges    every bridge created inside gets a fixed MAC as udev
#                    gives it on a host (bridge_mac_pin.sh next to this
#                    script; VEER_TEST_PIN_BRIDGE_MAC=0 turns it off)
#   --mask-udev      a tmpfs over /run/udev: the host's udevd never sees the
#                    namespace's devices, so `udevadm trigger --settle` on
#                    them would wait forever; without /run/udev/control the
#                    tests skip the trigger
#   --scratch DIR    TMPDIR: DIR made fresh, its leftovers listed and DIR
#                    removed afterwards
#   --state DIR      VEER_RUNTIME_STATE_DIR (the kernel runtimes' metadata):
#                    DIR made fresh, leftovers listed and DIR removed
#   --clang DIR      `clang` and `llvm-strip` on PATH through symlinks in DIR
#                    (removed afterwards) to $VEER_TEST_CLANG (default
#                    clang-18, else clang) and $VEER_TEST_LLVM_STRIP
#                    (default llvm-strip-19, else llvm-strip)
#   --no-host-state  do not print the host's network state before and after
# environment:
#   VEER_TEST_LOCK   the lock file held around the run (default
#                    /root/.veer-fw.lock; empty: no lock)
#
# Inside: / made rprivate; sysfs mounted again on /sys (it shows the network
# namespace of whoever mounts it: without this /sys/class/net lists the
# host's links), cgroup2 on /sys/fs/cgroup, a fresh bpffs over /sys/fs/bpf
# (pins never reach the host's) and a private one at /dev/shm/bpffs-NAME-<pid>
# exported as VEER_TEST_BPFFS, /run/netns on a tmpfs (named namespaces stay
# inside), loopback up. The host's network is never touched; its links,
# default route (gateway masked), rules and named namespaces are printed
# before and after. The command's exit status is the wrapper's.
set -u

tag=wrap
pin=0
mask_udev=0
scratch=
state=
clang_dir=
host_state=1
while [ $# -gt 0 ]; do
	case "$1" in
	--tag) tag=$2; shift 2 ;;
	--pin-bridges) pin=1; shift ;;
	--mask-udev) mask_udev=1; shift ;;
	--scratch) scratch=$2; shift 2 ;;
	--state) state=$2; shift 2 ;;
	--clang) clang_dir=$2; shift 2 ;;
	--no-host-state) host_state=0; shift ;;
	--) shift; break ;;
	-*) echo "netns_wrap.sh: unknown option $1" >&2; exit 2 ;;
	*) break ;;
	esac
done
[ $# -gt 0 ] || { echo "usage: netns_wrap.sh [options] [--] <command> [args...]" >&2; exit 2; }

if [ "${NETNS_WRAP_INNER:-}" != 1 ]; then
	host_state() {
		[ "$host_state" = 1 ] || return 0
		echo "host $1: links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] default=[$(ip route show default | sed 's/\(via\|src\) [^ ]*/\1 <addr>/g' | tr '\n' ' ')] rules=$(ip rule | wc -l) netns=[$(ip netns list | tr '\n' ' ')]"
	}
	[ "$(id -u)" = 0 ] || { echo "netns_wrap.sh: needs root" >&2; exit 2; }
	host_state before
	self=$(cd "$(dirname "$0")" && pwd)/$(basename "$0")
	lock=${VEER_TEST_LOCK-/root/.veer-fw.lock}
	set -- env NETNS_WRAP_INNER=1 NETNS_WRAP_TAG="$tag" NETNS_WRAP_PIN="$pin" NETNS_WRAP_UDEV="$mask_udev" \
		NETNS_WRAP_SCRATCH="$scratch" NETNS_WRAP_STATE="$state" NETNS_WRAP_CLANG="$clang_dir" \
		sh "$self" -- "$@"
	if [ -n "$lock" ]; then
		flock "$lock" unshare --net --mount "$@"
	else
		unshare --net --mount "$@"
	fi
	code=$?
	host_state after
	exit $code
fi

# Inside the namespaces (the options came through the environment).
tag=$NETNS_WRAP_TAG
mount --make-rprivate /
mount -t sysfs sysfs /sys
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null || true
mount -t bpf bpf /sys/fs/bpf
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
if [ "$NETNS_WRAP_UDEV" = 1 ] && [ -d /run/udev ]; then
	mount -t tmpfs tmpfs /run/udev
fi
BPFFS=/dev/shm/bpffs-$tag-$$
mkdir -p "$BPFFS"
mount -t bpf bpf "$BPFFS"
export VEER_TEST_BPFFS="$BPFFS"
ip link set lo up

pin_pid=
if [ "$NETNS_WRAP_PIN" = 1 ] && [ "${VEER_TEST_PIN_BRIDGE_MAC:-1}" = 1 ]; then
	pin_script=$(cd "$(dirname "$0")" && pwd)/bridge_mac_pin.sh
	if [ -f "$pin_script" ]; then
		# (its shell would report "Terminated" when it is stopped)
		sh "$pin_script" 2>/dev/null &
		pin_pid=$!
	else
		echo "warning: no $pin_script: bridges keep a MAC that follows their ports" >&2
	fi
fi
if [ -n "$NETNS_WRAP_SCRATCH" ]; then
	rm -rf "$NETNS_WRAP_SCRATCH"
	mkdir -p "$NETNS_WRAP_SCRATCH"
	export TMPDIR="$NETNS_WRAP_SCRATCH"
fi
if [ -n "$NETNS_WRAP_STATE" ]; then
	rm -rf "$NETNS_WRAP_STATE"
	mkdir -p "$NETNS_WRAP_STATE"
	export VEER_RUNTIME_STATE_DIR="$NETNS_WRAP_STATE"
fi
if [ -n "$NETNS_WRAP_CLANG" ]; then
	mkdir -p "$NETNS_WRAP_CLANG"
	cc_bin=$(command -v "${VEER_TEST_CLANG:-clang-18}" || command -v clang || true)
	strip_bin=$(command -v "${VEER_TEST_LLVM_STRIP:-llvm-strip-19}" || command -v llvm-strip || true)
	[ -n "$cc_bin" ] && ln -sf "$cc_bin" "$NETNS_WRAP_CLANG/clang"
	[ -n "$strip_bin" ] && ln -sf "$strip_bin" "$NETNS_WRAP_CLANG/llvm-strip"
	export PATH="$NETNS_WRAP_CLANG:$PATH"
	echo "clang: $(clang --version 2>/dev/null | head -1)"
fi

# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	[ -z "$pin_pid" ] || { pkill -P "$pin_pid" 2>/dev/null; kill "$pin_pid" 2>/dev/null; }
	umount "$BPFFS" 2>/dev/null || true
	rmdir "$BPFFS" 2>/dev/null || true
	if [ -n "$NETNS_WRAP_SCRATCH" ]; then
		# shellcheck disable=SC2012 # names for a listing only
		left=$(cd "$NETNS_WRAP_SCRATCH" 2>/dev/null && ls -A)
		if [ -n "$left" ]; then
			echo "left in TMPDIR after $tag:"
			# shellcheck disable=SC2012 # names for a listing only
			(cd "$NETNS_WRAP_SCRATCH" && ls -A | sed 's/^/  /')
		else
			echo "TMPDIR after $tag: empty"
		fi
		rm -rf "$NETNS_WRAP_SCRATCH"
	fi
	if [ -n "$NETNS_WRAP_STATE" ]; then
		state_left=$(cd "$NETNS_WRAP_STATE" 2>/dev/null && find . -mindepth 1 | head -20)
		[ -z "$state_left" ] || { echo "left in the kernel state dir after $tag:"; echo "$state_left" | sed 's/^/  /'; }
		rm -rf "$NETNS_WRAP_STATE"
	fi
	[ -z "$NETNS_WRAP_CLANG" ] || rm -rf "$NETNS_WRAP_CLANG"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

"$@"
code=$?
exit $code
