#!/bin/sh
# Port-forward (DNAT) cross-check through the Go perf matrix
# (TestDataplanePerfMatrix of the Go driver, the release gate's own test):
# its iptables, nftables and nftables-flowtable modes against Veer's TC
# engine (FORWARD_PERF_BINARY), same topology for all, one private
# namespace a scenario (netns_wrap.sh).
#
# usage: dnat.sh <out dir> [rounds]   (files next to this script: netns_wrap.sh, app.test, veer)
set -u
D=$(cd "$(dirname "$0")" && pwd)
OUT=$1 ROUNDS=${2:-2}
mkdir -p "$OUT"
# the driver walks up from its working directory to a Cargo.toml next to
# internal/app/ebpf; with FORWARD_PERF_BINARY set it builds nothing there
TREE=$D/dnat-tree
mkdir -p "$TREE/internal/app/ebpf"
touch "$TREE/Cargo.toml"
# 100000 short connections leave as many TIME_WAIT conntrack entries; the
# host default (nf_conntrack_max 8192, global, not per namespace) drops new
# connections for the netfilter modes. Same limit as rb-run.sh, restored after.
old_ctmax=$(sysctl -n net.netfilter.nf_conntrack_max)
old_hash=$(cat /sys/module/nf_conntrack/parameters/hashsize)
restore() {
	sysctl -qw net.netfilter.nf_conntrack_max="$old_ctmax"
	echo "$old_hash" >/sys/module/nf_conntrack/parameters/hashsize
}
trap restore EXIT
trap 'exit 1' INT TERM
sysctl -qw net.netfilter.nf_conntrack_max=524288
echo 65536 >/sys/module/nf_conntrack/parameters/hashsize
r=1
while [ "$r" -le "$ROUNDS" ]; do
	for sc in pf-bulk pf-conns pf-udp; do
		case $sc in
		pf-bulk) envs="FORWARD_PERF_PROTOCOL=tcp FORWARD_PERF_TCP_MODE=upload FORWARD_PERF_BYTES_PER_CONN=1073741824" ;;
		pf-conns) envs="FORWARD_PERF_PROTOCOL=tcp FORWARD_PERF_TCP_MODE=echo FORWARD_PERF_BYTES_PER_CONN=1024 FORWARD_PERF_CONNECTIONS=100000" ;;
		pf-udp) envs="FORWARD_PERF_PROTOCOL=udp" ;;
		esac
		start=$(date +%s)
		sh "$D/netns_wrap.sh" --tag rbdnat --no-host-state -- sh -c "cd '$TREE/internal/app' && exec env TMPDIR=/tmp \
FORWARD_RUN_PERF_TEST=1 FORWARD_PERF_MODES=iptables,nftables,nftables-flowtable,tc FORWARD_PERF_BINARY='$D/veer' $envs \
'$D/app.test' -test.v -test.run '^TestDataplanePerfMatrix\$' -test.count=1 -test.timeout=30m" >"$OUT/$sc-r$r.log" 2>&1
		echo "round $r $sc exit $? after $(( $(date +%s) - start )) s"
		grep -E "payload=" "$OUT/$sc-r$r.log" | sed 's/^ *//'
	done
	r=$((r + 1))
done
echo "host after: links=[$(ip -br link | awk '{print $1}' | tr '\n' ' ')] netns=[$(ip netns list | tr '\n' ' ')]"
ps -eo pid,comm | grep -E "app.test|veer" || echo "no leftover processes"
