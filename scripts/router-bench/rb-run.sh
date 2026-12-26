#!/bin/sh
# Router comparison driver (test box, root). Each case runs rb.sh in a fresh
# private network/mount namespace (netns_wrap.sh, under flock
# /root/.veer-fw.lock); rounds rotate the case order so no router always
# runs first or last.
#
# usage: rb-run.sh <out dir> <rounds> "<wan:dut> ..."
#   e.g. rb-run.sh /root/rb-out 3 "ipoe:plain ipoe:ipt ipoe:nft ipoe:nftft ipoe:owrt ipoe:owrtft ipoe:veer"
# environment: passed through to rb.sh / rbmeasure.py (RB_*).
set -u
D=$(cd "$(dirname "$0")" && pwd)
OUT=$1 ROUNDS=$2 CASES=$3
mkdir -p "$OUT"
KV=$(uname -r)
PM=/root/pppmod-$KV

# Host preparation: PPP modules (this cloud kernel has CONFIG_PPP unset; they
# are built from the same kernel's sources), /dev/ppp, netfilter modules, a
# conntrack table big enough for the connection-rate tests (default 8192).
for m in slhc ppp_generic pppox pppoe ppp_async ppp_synctty; do
	lsmod | grep -q "^$m " || insmod "$PM/$m.ko" || { echo "insmod $m failed"; exit 1; }
done
[ -e /dev/ppp ] || mknod /dev/ppp c 108 0
for m in nf_conntrack nf_nat nf_flow_table nf_flow_table_inet nft_flow_offload nft_ct nft_nat nft_masq nft_chain_nat \
	nft_reject_inet nft_fib_inet nft_compat xt_conntrack xt_MASQUERADE xt_TCPMSS iptable_nat iptable_filter iptable_mangle; do
	modprobe "$m" 2>/dev/null || echo "modprobe $m failed"
done
old_ctmax=$(sysctl -n net.netfilter.nf_conntrack_max)
old_hash=$(cat /sys/module/nf_conntrack/parameters/hashsize)
sysctl -qw net.netfilter.nf_conntrack_max=524288
echo 65536 >/sys/module/nf_conntrack/parameters/hashsize
echo "host: $(uname -r), $(nproc) CPUs, $(lscpu | sed -n 's/^Model name: *//p' | head -1), conntrack max 524288"
{
	echo "kernel $(uname -a)"
	lscpu | grep -E "Model name|^CPU\(s\)|Hypervisor"
	free -m | head -2
	echo "iperf3: $(iperf3 --version | head -1)"
	echo "netperf: $(netperf -V 2>&1 | head -1)"
	echo "pppd: $(pppd --version 2>&1 | head -1); AC: $(/opt/accel-ppp/sbin/accel-pppd -V 2>&1 | head -1) (kernel-mode PPPoE)"
	echo "iptables-legacy: $(iptables-legacy --version); iptables-nft: $(iptables-nft --version); nft: $(nft --version)"
	echo "veer: $("${RB_VEER:-/dev/shm/rb/veer}" version 2>&1 | head -1)"
} >"$OUT/env.txt"

n=$(echo "$CASES" | wc -w)
r=1
while [ "$r" -le "$ROUNDS" ]; do
	# rotate by (r-1)*k so each case changes position between rounds
	shift_by=$(( ((r - 1) * 3) % n ))
	set -- $CASES
	i=0
	while [ $i -lt "$shift_by" ]; do first=$1; shift; set -- "$@" "$first"; i=$((i + 1)); done
	for c in "$@"; do
		wan=${c%%:*} dut=${c#*:}
		start=$(date +%s)
		sh "$D/netns_wrap.sh" --tag rb --no-host-state -- env RB_ROUND="$r" sh "$D/rb.sh" "$dut" "$wan" "$OUT"
		echo "round $r $wan:$dut exit $? after $(( $(date +%s) - start )) s"
	done
	r=$((r + 1))
done

sysctl -qw net.netfilter.nf_conntrack_max="$old_ctmax"
echo "$old_hash" >/sys/module/nf_conntrack/parameters/hashsize
echo "host after: links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] rules=$(ip rule | wc -l) netns=[$(ip netns list | tr '\n' ' ')]"
ps -eo pid,comm | grep -E "iperf3|netserver|pppd|accel-pppd|app.test|veer|procd|netifd" || echo "no leftover processes"
