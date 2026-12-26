#!/bin/sh
# One-time test box setup for the router comparison (Debian 12, root;
# idempotent). Installs the generators, builds the PPP modules the cloud
# kernel lacks, builds accel-ppp and fetches the OpenWrt rootfs.
#
# What it leaves on the box: packages iperf3 netperf ppp tcpdump nftables
# iptables curl build-essential (plus cmake libpcre2-dev libssl-dev git for
# accel-ppp), linux-headers-$(uname -r), /root/pppmod-$(uname -r),
# /opt/accel-ppp, /root/owrt. netperf's package starts a netserver service
# on the host: it is stopped and disabled here (the tests start their own
# inside the test namespaces).
set -eu
KV=$(uname -r)
D=$(cd "$(dirname "$0")" && pwd)

# 1. generators and tools
export DEBIAN_FRONTEND=noninteractive
need=
for p in iperf3 netperf ppp tcpdump nftables iptables curl build-essential "linux-headers-$KV"; do
	dpkg -s "$p" >/dev/null 2>&1 || need="$need $p"
done
[ -z "$need" ] || apt-get install -y -q $need >/dev/null
systemctl disable --now netperf >/dev/null 2>&1 || true
pkill -x netserver 2>/dev/null || true
netperf -V | head -1
iperf3 --version | head -1

# 2. the PPP modules the cloud kernel lacks, and accel-ppp
sh "$D/../qos-box/ppp-setup.sh"

# 3. OpenWrt's official x86-64 rootfs, checked against the release's sha256sums
REL=${RB_OWRT_RELEASE:-25.12.6}
OW=/root/owrt
if [ ! -f "$OW/rootfs.tar.gz" ]; then
	mkdir -p "$OW"
	base=https://downloads.openwrt.org/releases/$REL/targets/x86/64
	curl -fsS -m 60 -o "$OW/sha256sums" "$base/sha256sums"
	name=openwrt-$REL-x86-64-rootfs.tar.gz
	curl -fsS -m 300 -o "$OW/rootfs.tar.gz" "$base/$name"
	want=$(grep " \*$name\$" "$OW/sha256sums" | cut -d' ' -f1)
	got=$(sha256sum "$OW/rootfs.tar.gz" | cut -d' ' -f1)
	[ -n "$want" ] && [ "$want" = "$got" ] || { echo "rootfs sha256 mismatch ($want vs $got)"; rm -f "$OW/rootfs.tar.gz"; exit 1; }
	echo "OpenWrt $REL rootfs sha256 OK $got"
fi
df -h / | tail -1
