#!/bin/sh
# attach.sh: a throwaway pair of netns joined by a veth pair; the Rust loader
# attaches the TC programs (cls_bpf, then tcx; legacy and pipeline sets) and
# XDP to vb in the second netns, pings across, and detaches.
set -u
D=/dev/shm/riir
A=riirA$$
B=riirB$$
# ip netns exec remounts /sys, so link pins go to a bpffs of our own.
mkdir -p "$D/bpffs" && mount -t bpf bpf "$D/bpffs"
export VEER_SPIKE_PIN_DIR="$D/bpffs"
cleanup() {
	ip netns del "$A" 2>/dev/null
	ip netns del "$B" 2>/dev/null
	umount "$D/bpffs" 2>/dev/null
	rmdir "$D/bpffs" 2>/dev/null
}
trap cleanup EXIT
trap 'cleanup; exit 1' INT TERM
ip netns add "$A"
ip netns add "$B"
ip link add va netns "$A" type veth peer name vb netns "$B"
ip -n "$A" link set lo up
ip -n "$B" link set lo up
ip -n "$A" addr add 10.250.0.1/24 dev va
ip -n "$B" addr add 10.250.0.2/24 dev vb
ip -n "$A" addr add fd00:250::1/64 dev va nodad
ip -n "$B" addr add fd00:250::2/64 dev vb nodad
ip -n "$A" link set va up
ip -n "$B" link set vb up
sleep 1
PING="ip netns exec $A ping -c 3 -i 0.2 -W 1 10.250.0.2 >/dev/null && ip netns exec $A ping -6 -c 3 -i 0.2 -W 1 fd00:250::2 >/dev/null && echo PING_OK"
ip netns exec "$A" ping -c 1 -W 1 10.250.0.2 >/dev/null && echo "BASELINE ping ok"
for mode in clsbpf tcx; do
	for set in legacy pipeline; do
		echo "=== $mode $set"
		ip netns exec "$B" "$D/veer-ebpf-spike" attach --tc "$D/obj/forward-tc-bpf.o" --ifname vb --mode "$mode" --set "$set" --exec "$PING"
		echo "RESULT $mode $set rc=$?"
		echo "AFTER_DETACH tc filters: ingress=[$(ip netns exec "$B" tc filter show dev vb ingress | tr '\n' ' ')] egress=[$(ip netns exec "$B" tc filter show dev vb egress | tr '\n' ' ')]"
	done
done
echo "=== xdp"
ip netns exec "$B" "$D/veer-ebpf-spike" attach --xdp "$D/obj/forward-xdp-bpf.o" --ifname vb --mode xdp --exec "$PING"
echo "RESULT xdp rc=$?"
echo "AFTER_DETACH link: $(ip -n "$B" -d link show vb | tr '\n' ' ' | grep -o 'xdp[a-z]* [^ ]*' || echo no-xdp)"
ip netns exec "$A" ping -c 1 -W 1 10.250.0.2 >/dev/null && echo "FINAL ping ok"
