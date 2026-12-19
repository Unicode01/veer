#!/bin/sh
# veer_kfuncs with DKMS and the daemon's build after a kernel upgrade, on a
# test machine (docs/KERNEL.md "Rebuilding automatically after a kernel
# upgrade"). Runs as root inside netns_wrap.sh; run.sh starts it.
#
#   dkms     `veer kfuncs dkms install` with the real dkms: registered, built
#            for the running kernel with BTF and handed to Veer; another
#            installed kernel built with its vmlinux (handed over) and
#            without it (checked only); dkms-build.sh without the Veer
#            binary and with a source that does not build (the
#            placeholder); --refresh; a build for the running kernel whose
#            headers ship no vmlinux (as Proxmox VE's) on a host without LLVM
#   boot     the daemon on a kernel without a module, a TCP stream through
#            its Egress NAT: it builds the module in the background,
#            hot-restarts and loads it; the stream goes on
#   headers  no headers: the build fails, the status says why, no restart,
#            no second try at the next start; headers back: built and loaded
#   remove   `veer kfuncs dkms remove`
#
#   c0 192.168.1.10 -- lan0 [br-lan 192.168.1.1]  Egress NAT  wan0 203.0.113.2 -- srv 203.0.113.1
#
# environment: RT_VEER (the daemon, built with veer_kfuncs), RT_OUT. The
# machine needs dkms (apt install --no-install-recommends dkms), the running
# kernel's headers, python3. Every check prints PASS or FAIL; the last line
# is "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${RT_VEER:-$D/veer}
OUT=${RT_OUT:-$D/out-kfuncs}
W=${TMPDIR:-/dev/shm}/kfx
OPT=$W/opt
PORT=18185
URL=http://127.0.0.1:$PORT
TOKEN=kfuncs-box-token-0123456789abcdef
SRV=203.0.113.1
REL=$(uname -r)
MARKER=$OPT/.hot-restart-kernel

rm -rf "$W" "$OUT"
mkdir -p "$W/d" "$OPT" "$OUT" || exit 1
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { # what got want
	if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got $2, want $3"; fi
}
between() { # what got low high (numbers)
	if awk -v g="$2" -v l="$3" -v h="$4" 'BEGIN {exit !(g != "" && g + 0 >= l && g + 0 <= h)}'; then ok "$1: $2"; else bad "$1: got $2, want $3..$4"; fi
}
has() { # what text needle
	case $2 in *"$3"*) ok "$1" ;; *) bad "$1: no \"$3\" in: $(echo "$2" | tr '\n' ' ' | cut -c1-400)" ;; esac
}
api() { # method path [json]: the body on stdout, the status in $W/code
	if [ $# -ge 3 ]; then
		curl -sS --max-time 10 -o "$W/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOKEN" \
			-H "Content-Type: application/json" -d "$3" "$URL$2" >"$W/code" 2>/dev/null
	else
		curl -sS --max-time 10 -o "$W/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOKEN" "$URL$2" >"$W/code" 2>/dev/null
	fi
	cat "$W/body" 2>/dev/null
}
py() { # expression over d (the JSON on stdin)
	python3 -c "import json,sys
d=json.load(sys.stdin)
print($1)" 2>/dev/null
}
now() { date +%s.%N; }
since() { awk -v a="$1" -v b="$2" 'BEGIN {printf "%.1f", b - a}'; }
helper() { api GET /api/kernel/runtime | py "d.get('kernel_helper_module', {})$1"; }
record() { # release field: from the build record beside the module
	py "d.get('$2')" <"$OPT/kernel/$1/auto-build.json"
}
btf() { if readelf -S "$1" 2>/dev/null | grep -q '\.BTF '; then echo yes; else echo no; fi; }
vermagic() { modinfo -F vermagic "$1" 2>/dev/null | awk '{print $1}'; }

if [ -d /sys/module/veer_kfuncs ]; then
	echo "veer_kfuncs is loaded already: unload it first"
	exit 1
fi
if ls -d /usr/src/veer_kfuncs-* >/dev/null 2>&1; then
	echo "a veer_kfuncs DKMS source is there already: $(ls -d /usr/src/veer_kfuncs-*)"
	exit 1
fi
command -v dkms >/dev/null || { echo "dkms is not installed"; exit 1; }
HDR=$(readlink -f "/lib/modules/$REL/build")
[ -f "$HDR/Makefile" ] || { echo "no headers for $REL"; exit 1; }
# Another installed kernel with headers, for the builds DKMS does when a
# kernel is installed.
K2=
for k in /lib/modules/*; do
	k=${k##*/}
	[ "$k" != "$REL" ] && [ -f "/lib/modules/$k/build/Makefile" ] && { K2=$k; break; }
done
RUN_DIR_MADE=
[ -d /run/veer-kfuncs ] || { mkdir -p /run/veer-kfuncs && RUN_DIR_MADE=1; }

SUP_PID=
BG_PIDS=
HIDDEN=
VMLINUX_AWAY=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	stop_daemon
	for p in $BG_PIDS; do kill "$p" 2>/dev/null; done
	[ -z "$HIDDEN" ] || umount "$HDR" 2>/dev/null
	[ -z "$VMLINUX_AWAY" ] || mv -f "$VMLINUX_AWAY" "${VMLINUX_AWAY%.veer-test-away}"
	if ls -d /usr/src/veer_kfuncs-* >/dev/null 2>&1; then
		echo "cleanup: $("$OPT/veer" kfuncs dkms remove --install-dir "$OPT" 2>&1 | tr '\n' ' ')"
	fi
	[ -d /sys/module/veer_kfuncs ] && { rmmod veer_kfuncs && echo "cleanup: unloaded veer_kfuncs"; }
	[ -z "$RUN_DIR_MADE" ] || rmdir /run/veer-kfuncs 2>/dev/null
	echo "panic lines in the daemon logs: $(cat "$OUT"/veer-*.log 2>/dev/null | grep -ci panic)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# The service manager: starts the daemon again 3 s after it exits, as the
# systemd unit (Restart=always, RestartSec=3) and OpenRC's supervise-daemon do.
start_daemon() { # log
	LOG=$1
	rm -f "$W/stop"
	: >"$W/exits"
	(
		cd "$W/d" || exit 1
		while [ ! -f "$W/stop" ]; do
			VEER_HOT_RESTART_MARKER=$MARKER "$OPT/veer" -config "$W/d/config.json" >>"$LOG" 2>&1 &
			echo $! >"$W/veer.pid"
			wait $!
			echo "$? $(now)" >>"$W/exits"
			[ -f "$W/stop" ] || sleep 3
		done
	) &
	SUP_PID=$!
}
stop_daemon() {
	[ -n "$SUP_PID" ] || return 0
	touch "$W/stop"
	kill "$(cat "$W/veer.pid" 2>/dev/null)" 2>/dev/null
	wait "$SUP_PID" 2>/dev/null
	SUP_PID=
}
restart_daemon() { # the service manager restarts it after a plain stop
	n=$(wc -l <"$W/exits" 2>/dev/null || echo 0)
	kill "$(cat "$W/veer.pid")"
	i=0
	until [ "$(wc -l <"$W/exits" 2>/dev/null || echo 0)" -gt "$n" ] || [ $i -gt 100 ]; do
		i=$((i + 1))
		sleep 0.2
	done
}
wait_ready() { # seconds: until the API answers; prints when
	i=0
	until api GET /api/kernel/runtime >/dev/null 2>&1 && [ "$(cat "$W/code")" = 200 ]; do
		i=$((i + 1))
		[ $i -lt $(($1 * 10)) ] || return 1
		sleep 0.1
	done
	now
}
wait_state() { # state seconds: the build record of the running kernel
	i=0
	until [ "$(record "$REL" state 2>/dev/null)" = "$1" ]; do
		i=$((i + 1))
		[ $i -lt $(($2 * 5)) ] || return 1
		sleep 0.2
	done
	now
}

echo "tools: kernel $REL; other kernel ${K2:-none}; $(dkms --version 2>&1 | head -1); $(python3 --version 2>&1); CPUs $(nproc)"
install -m 755 "$VEER" "$OPT/veer"

# --- dkms ----------------------------------------------------------------------------
echo "--- dkms"
t0=$(now)
"$OPT/veer" kfuncs dkms install --install-dir "$OPT" >"$OUT/dkms-install.txt" 2>&1
rc=$?
t1=$(now)
check "dkms install: exit status" "$rc" 0
echo "dkms install took $(since "$t0" "$t1") s; its output ends: $(tail -3 "$OUT/dkms-install.txt" | tr '\n' ' ' | cut -c1-300)"
VER=$(py "d['version']" <"$OPT/kernel/dkms.json")
SRC=$(py "d['source_dir']" <"$OPT/kernel/dkms.json")
check "dkms.json names the source directory" "$SRC" "/usr/src/veer_kfuncs-$VER"
check "the source directory is Veer's" "$(test -f "$SRC/.veer" && test -x "$SRC/dkms-build.sh" && echo yes)" yes
has "dkms status" "$(dkms status -m veer_kfuncs -v "$VER" 2>&1)" "$REL, $(uname -m): installed"
mod=$OPT/kernel/$REL/veer_kfuncs.ko
check "Veer's copy for $REL" "$(test -f "$mod" && echo yes)/$(vermagic "$mod")/$(btf "$mod")" "yes/$REL/yes"
check "Veer's copy: root-owned, 0644" "$(stat -c '%U %a' "$mod" 2>/dev/null)" "root 644"
check "build record for $REL" "$(record "$REL" origin)/$(record "$REL" state)" dkms/built
dkms_copy=$(ls /lib/modules/"$REL"/updates/dkms/veer_kfuncs.ko* 2>/dev/null | head -1)
check "DKMS installed its own copy" "$(test -n "$dkms_copy" && echo yes)" yes
status=$("$OPT/veer" kfuncs status --install-dir "$OPT" 2>&1)
has "status: dkms line" "$status" "dkms:             veer_kfuncs/$VER"
has "status: automatic build line" "$status" "automatic build:  built (dkms"

if [ -n "$K2" ]; then
	k2vm=$(readlink -f "/lib/modules/$K2/build")/vmlinux
	mod2=$OPT/kernel/$K2/veer_kfuncs.ko
	dkms install -m veer_kfuncs -v "$VER" -k "$K2" >"$OUT/dkms-k2.txt" 2>&1
	check "dkms install for $K2: exit status" "$?" 0
	if [ -f "$k2vm" ]; then
		check "with $K2's vmlinux: Veer's copy" "$(test -f "$mod2" && echo yes)/$(vermagic "$mod2")/$(btf "$mod2")" "yes/$K2/yes"
		check "...build record" "$(record "$K2" state)" built
		# Without it (distribution headers ship none): checked only.
		mv "$k2vm" "$k2vm.veer-test-away" && VMLINUX_AWAY=$k2vm.veer-test-away
		dkms remove -m veer_kfuncs -v "$VER" -k "$K2" >/dev/null 2>&1
		rm -rf "$OPT/kernel/$K2"
		dkms install -m veer_kfuncs -v "$VER" -k "$K2" >"$OUT/dkms-k2-nobtf.txt" 2>&1
		check "dkms install for $K2 without its vmlinux: exit status" "$?" 0
		mv -f "$VMLINUX_AWAY" "$k2vm" && VMLINUX_AWAY=
	fi
	check "without BTF of $K2: no copy for Veer" "$(test -e "$mod2" && echo yes || echo no)" no
	check "...build record" "$(record "$K2" origin)/$(record "$K2" state)" dkms/checked
	k2copy=$(ls /lib/modules/"$K2"/updates/dkms/veer_kfuncs.ko* 2>/dev/null | head -1)
	check "...DKMS installed its copy (it never loads in Veer)" "$(test -n "$k2copy" && echo yes)" yes
else
	echo "no other kernel with headers: the builds for a kernel not running are not checked"
fi

# dkms-build.sh's fallbacks, run by hand in copies of the source.
cp -R "$SRC" "$W/fb1"
sed -i "s|^veer=.*|veer=/nonexistent/veer|" "$W/fb1/dkms-build.sh"
(cd "$W/fb1" && sh ./dkms-build.sh "$REL" "$HDR") >"$OUT/fb1.txt" 2>&1
check "without the Veer binary: exit status" "$?" 0
has "...it says so" "$(cat "$OUT/fb1.txt")" "is gone; building this package's source without BTF"
check "...the module built from the package source" "$(modinfo -F version "$W/fb1/veer_kfuncs.ko" 2>/dev/null)/$(vermagic "$W/fb1/veer_kfuncs.ko")" "$(modinfo -F version "$mod")/$REL"
cp -R "$SRC" "$W/fb2"
sed -i "s|^veer=.*|veer=/nonexistent/veer|" "$W/fb2/dkms-build.sh"
echo '#error "kfuncs box: a source that does not build"' >>"$W/fb2/veer_kfuncs.c"
(cd "$W/fb2" && sh ./dkms-build.sh "$REL" "$HDR") >"$OUT/fb2.txt" 2>&1
check "a source that does not build: exit status" "$?" 0
has "...placeholder" "$(modinfo -F description "$W/fb2/veer_kfuncs.ko" 2>/dev/null)" "placeholder"
check "...for $REL" "$(vermagic "$W/fb2/veer_kfuncs.ko")" "$REL"
cp -R "$SRC" "$W/fb3"
echo '#error "kfuncs box: a source that does not build"' >>"$W/fb3/veer_kfuncs.c"
sed -i "s|^veer=.*|veer=/bin/false|" "$W/fb3/dkms-build.sh"
(cd "$W/fb3" && sh ./dkms-build.sh "$REL" "$HDR") >"$OUT/fb3.txt" 2>&1
check "the Veer build failing: exit status" "$?" 0
has "...placeholder" "$(modinfo -F description "$W/fb3/veer_kfuncs.ko" 2>/dev/null)" "placeholder"

out=$("$OPT/veer" kfuncs dkms install --refresh --install-dir "$OPT" 2>&1)
check "--refresh with the same binary: exit status" "$?" 0
has "...nothing to do" "$out" "veer_kfuncs/$VER is registered already"

# The daemon's build after a boot when the headers ship no vmlinux (Proxmox
# VE's do not): the BTF comes from the running kernel through pahole, which
# must not need LLVM. A shim stands in for a missing llvm-objcopy.
mkdir -p "$W/nollvm"
printf '#!/bin/sh\necho "llvm-objcopy: not installed (kfuncs box shim)" >&2\nexit 127\n' >"$W/nollvm/llvm-objcopy"
chmod 755 "$W/nollvm/llvm-objcopy"
hvm=$HDR/vmlinux
if [ -f "$hvm" ]; then mv "$hvm" "$hvm.veer-test-away" && VMLINUX_AWAY=$hvm.veer-test-away; fi
PATH=$W/nollvm:$PATH "$OPT/veer" kfuncs build --install-dir "$W/nb" >"$OUT/build-novmlinux.txt" 2>&1
check "a build without the headers' vmlinux or LLVM: exit status" "$?" 0
nb=$W/nb/kernel/$REL/veer_kfuncs.ko
check "...BTF from the running kernel" "$(vermagic "$nb")/$(btf "$nb")" "$REL/yes"
has "...kbuild had no vmlinux" "$(cat "$OUT/build-novmlinux.txt")" "due to unavailability of vmlinux"
[ -z "$VMLINUX_AWAY" ] || { mv -f "$VMLINUX_AWAY" "$hvm" && VMLINUX_AWAY=; }

# --- boot ----------------------------------------------------------------------------
echo "--- boot"
for n in c0 srv; do
	ip netns add $n
	ip netns exec $n ip link set lo up
	ip netns exec $n sysctl -qw net.ipv6.conf.all.disable_ipv6=1
done
ip link add br-lan type bridge
ip link set br-lan up
ip addr add 192.168.1.1/24 dev br-lan
ip link add lan0 type veth peer name eth0 netns c0
ip link set lan0 master br-lan
ip link set lan0 up
ip netns exec c0 ip link set eth0 up
ip netns exec c0 ip addr add 192.168.1.10/24 dev eth0
ip netns exec c0 ip route add default via 192.168.1.1
ip link add wan0 type veth peer name eth0 netns srv
ip link set wan0 up
ip addr add 203.0.113.2/24 dev wan0
ip netns exec srv ip link set eth0 up
ip netns exec srv ip addr add $SRV/24 dev eth0
sysctl -qw net.ipv4.ip_forward=1
cat >"$W/d/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "default_engine": "auto"
}
EOF
# The Egress NAT first, in a run that does not build (no dkms.json): the
# boot run below has it from the start, as a host has after a reboot. No
# module for the running kernel from here on.
rm -f "$mod" "$OPT/kernel/$REL/auto-build.json"
mv "$OPT/kernel/dkms.json" "$W/dkms.json.away"
start_daemon "$OUT/veer-setup.log"
wait_ready 60 >/dev/null || { echo "the daemon did not come up"; tail -20 "$OUT/veer-setup.log" | cut -c1-240; exit 1; }
t0=$(now)
api POST /api/egress-nats '{"parent_interface":"br-lan","out_interface":"wan0","out_source_ip":"203.0.113.2","protocol":"tcp+udp+icmp"}' >/dev/null
check "Egress NAT: HTTP" "$(cat "$W/code")" 200
nat() { api GET /api/egress-nats | py "d[0].get('status', '') + '/' + d[0].get('effective_kernel_engine', '')"; }
i=0
until [ "$(nat)" = running/tc ] || [ $i -gt 150 ]; do
	i=$((i + 1))
	sleep 0.1
done
check "Egress NAT runs in the kernel" "$(nat)" running/tc
echo "POST to running: $(since "$t0" "$(now)") s"
stop_daemon
mv "$W/dkms.json.away" "$OPT/kernel/dkms.json"

# The boot: the client keeps trying to connect from before the daemon starts.
ip netns exec srv python3 -u "$D/flows.py" ticks 7100 >"$W/srv.log" 2>&1 &
BG_PIDS="$BG_PIDS $!"
ip netns exec c0 python3 -u "$D/flows.py" follow $SRV 7100 >"$W/follow.log" 2>&1 &
BG_PIDS="$BG_PIDS $!"
sleep 1
t_start=$(now)
start_daemon "$OUT/veer-boot.log"
t_ready=$(wait_ready 60) || { echo "the daemon did not come up"; tail -20 "$OUT/veer-boot.log" | cut -c1-240; exit 1; }
echo "daemon start to the API answering: $(since "$t_start" "$t_ready") s"
check "no module is loaded yet" "$(test -d /sys/module/veer_kfuncs && echo yes || echo no)" no
has "the API before the build: the reason" "$(helper "['reason']")" "no veer_kfuncs.ko for running kernel $REL; Veer is building it in the background"
check "...dkms_version" "$(helper "['dkms_version']")" "$VER"
check "...auto_build" "$(helper ".get('auto_build', {}).get('origin')")/$(helper ".get('auto_build', {}).get('state')")" boot/queued
t_building=$(wait_state building 30) || bad "the build did not start in 30 s"
between "seconds from the API answering to the build" "$(since "$t_ready" "${t_building:-$t_ready}")" 8 12
has "the API while building" "$(helper "['reason']")" "Veer is building it in the background"
first=$(awk '$2 == "connected" {print $1; exit}' "$W/follow.log")
between "seconds from the daemon start to the client's connection through the NAT (base dataplane)" "$(since "$t_start" "${first:-0}")" 0 5
i=0
until [ "$(wc -l <"$W/exits")" -ge 1 ] || [ $i -gt 900 ]; do
	i=$((i + 1))
	sleep 0.2
done
exit_line=$(head -1 "$W/exits")
check "the daemon exits to restart" "$(echo "$exit_line" | cut -d' ' -f1)" 75
t_exit=$(echo "$exit_line" | cut -d' ' -f2)
built=$(grep -o "built for kernel [^ ]* in [0-9.]* s" "$OUT/veer-boot.log" | head -1)
echo "build: $built; build start to exit $(since "${t_building:-0}" "${t_exit:-0}") s"
check "...build record" "$(record "$REL" origin)/$(record "$REL" state)" boot/built
t_back=$(wait_ready 60) || bad "the daemon did not come back"
echo "exit to the API answering again: $(since "${t_exit:-0}" "${t_back:-0}") s (3 s of it the service manager's delay)"
i=0
until [ ! -e "$MARKER" ] || [ $i -gt 100 ]; do
	i=$((i + 1))
	sleep 0.1
done
check "the marker and its note are gone" "$(test -e "$MARKER" || test -e "$MARKER.kfuncs-build" && echo there || echo gone)" gone
check "the module is loaded" "$(test -d /sys/module/veer_kfuncs && echo yes || echo no)" yes
check "the API: loaded/available" "$(helper "['loaded']")/$(helper "['available']")" True/True
has "the log: loaded by the hot restart" "$(cat "$OUT/veer-boot.log")" "loaded by the hot restart after the automatic build"
check "the log: one build" "$(grep -c "building it in the background in" "$OUT/veer-boot.log")" 1
sleep 3
check "the Egress NAT after the restart" "$(nat)" running/tc
gap=$(awk '$2 ~ /^[0-9]+$/ {if (p != "") {g = $1 - p; if (g > m) m = g}; p = $1} END {printf "%.3f", m}' "$W/follow.log")
ticks=$(awk -v a="$t_exit" -v b="${t_back:-0}" '$2 ~ /^[0-9]+$/ && $1 >= a && $1 <= b {n++} END {print n + 0}' "$W/follow.log")
echo "ticks from the exit to the API answering again: $ticks; longest gap between ticks: $gap s; lines $(wc -l <"$W/follow.log")"
check "one TCP connection through the NAT, never ended (client connections/ends, server ends)" "$(grep -c ' connected' "$W/follow.log")/$(grep -c ' end ' "$W/follow.log")/$(grep -c '^end' "$W/srv.log")" 1/0/0
between "...longest gap between its ticks, seconds" "$gap" 0 0.5
check "a new connection after the restart" "$(ip netns exec c0 python3 "$D/flows.py" probe $SRV 7100 | cut -d' ' -f1)" ok
for p in $BG_PIDS; do kill "$p" 2>/dev/null; done
BG_PIDS=
stop_daemon
check "a cold stop unloads the module" "$(test -d /sys/module/veer_kfuncs && echo loaded || echo unloaded)" unloaded

# --- headers -------------------------------------------------------------------------
echo "--- headers"
rm -f "$mod" "$OPT/kernel/$REL/auto-build.json"
mkdir -p "$W/empty"
mount --bind "$W/empty" "$HDR" && HIDDEN=1
start_daemon "$OUT/veer-headers.log"
wait_ready 60 >/dev/null || { echo "the daemon did not come up"; exit 1; }
t_failed=$(wait_state failed 60) || bad "no failed record in 60 s"
check "...headers_missing" "$(record "$REL" headers_missing)" True
reason=$(record "$REL" reason)
echo "the record's reason: $reason"
has "the API: the reason" "$(helper "['reason']")" "; the automatic build failed: $reason"
check "the API: auto_build state" "$(helper ".get('auto_build', {}).get('state')")" failed
pid=$(cat "$W/veer.pid")
sleep 15
check "no restart after the failure" "$(cat "$W/veer.pid")/$(wc -l <"$W/exits" 2>/dev/null || echo 0)" "$pid/0"
finished=$(record "$REL" finished_at)
restart_daemon
wait_ready 60 >/dev/null || bad "the daemon did not come back"
sleep 15
check "the next start does not try again" "$(grep -c "building it in the background in" "$OUT/veer-headers.log")/$(record "$REL" finished_at)" "1/$finished"
has "...it says why" "$(cat "$OUT/veer-headers.log")" "failed before"
umount "$HDR" && HIDDEN=
restart_daemon
wait_ready 60 >/dev/null || bad "the daemon did not come back"
wait_state building 30 >/dev/null || bad "headers back: no build in 30 s"
i=0
until [ "$(awk '$1 == 75' "$W/exits" 2>/dev/null | wc -l)" -ge 1 ] || [ $i -gt 900 ]; do
	i=$((i + 1))
	sleep 0.2
done
wait_ready 60 >/dev/null || bad "the daemon did not come back after the build"
sleep 2
check "headers back: built and loaded" "$(record "$REL" state)/$(test -d /sys/module/veer_kfuncs && echo loaded || echo unloaded)" built/loaded
stop_daemon

# --- remove --------------------------------------------------------------------------
echo "--- remove"
out=$("$OPT/veer" kfuncs dkms remove --install-dir "$OPT" 2>&1)
check "dkms remove: exit status" "$?" 0
echo "$out" | sed 's/^/  /'
check "dkms status after remove" "$(dkms status -m veer_kfuncs 2>&1 | grep -c veer_kfuncs)" 0
check "no source left" "$(ls -d /usr/src/veer_kfuncs-* 2>/dev/null | wc -l)" 0
check "no DKMS copies left" "$(ls /lib/modules/*/updates/dkms/veer_kfuncs.ko* 2>/dev/null | wc -l)" 0
check "dkms.json gone, Veer's module kept" "$(test -e "$OPT/kernel/dkms.json" && echo there || echo gone)/$(test -f "$mod" && echo kept)" gone/kept

echo "RESULT pass=$pass fail=$fail"
