#!/bin/sh
# Flow and NAT maps that take memory per entry (BPF_F_NO_PREALLOC, the
# default from Linux 6.6) against maps that reserve every entry up front
# (kernel_maps_preallocate: true): bursts of new connections and the time
# per packet of established ones. Runs as root inside netns_wrap.sh; run.sh
# starts it ("run.sh alloc").
#
#   cli 192.168.1.100 -- lan0 [br-lan 192.168.1.1]  wan0 ------- eth0  srv
#                                          203.0.113.2     203.0.113.1, 8.8.8.8
#
# The two variants take turns, each in a daemon of its own started from a
# fresh directory, and each round starts with the other one, so drift of
# the machine falls on both alike. In a round a variant:
#   - sends MA_FLOWS new UDP flows from the client as fast as MA_PROCS raw
#     sockets go (burst.py), over 8 destination ports, egress NAT on the
#     WAN port: the time per program run over the burst, the flows and NAT
#     mappings the kernel holds afterwards, diag_map_alloc_fail, the
#     memory of the flow and NAT maps (bpftool's bytes_memlock, their real
#     usage from 6.4 on, without the rounding of kmalloc) and how much the
#     kernel's unreclaimable slab grew (SUnreclaim, which also holds the
#     entries' kmalloc size classes);
#   - runs 4 TCP streams up and then down, and 4 UDP streams up, at a
#     fixed rate, segmentation offload off at both ends, so one packet is
#     one run: the time per run of established flows (a UDP flow's record
#     is written anew now and then, which allocates with per-entry maps).
#
# usage: mapalloc.sh
# environment: MA_VEER (the daemon), MA_PLUGINS (a directory with lan_core/),
# MA_OUT, MA_ROUNDS (5), MA_FLOWS (30000), MA_PROCS (4), MA_SECS (8),
# MA_RATE (kbit/s for each of the 4 streams, 50000).
# Lines "MAPS <round> <variant> <memlock> <maps>", "BURST <round> <variant>
# <seconds> <ns per run> <runs> flows=<n> nat=<n> alloc_fail=<n>
# memlock=<bytes> slab=<KiB>" and "AB <round> <variant> <direction> <kbit/s> <ns per
# run> <runs>" are the samples. The last line is "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${MA_VEER:-$D/veer}
PLUGINS=${MA_PLUGINS:-$D/plugins}
OUT=${MA_OUT:-$D/out-alloc}
ROUNDS=${MA_ROUNDS:-5}
FLOWS=${MA_FLOWS:-30000}
PROCS=${MA_PROCS:-4}
SECS=${MA_SECS:-8}
RATE=${MA_RATE:-50000}
W=${TMPDIR:-/dev/shm}/mapalloc
PORT=18172
URL=http://127.0.0.1:$PORT
TOKEN=ma-alloc-token-0123456789abcdef
VARIANTS="ondemand prealloc"

rm -rf "${W:?}" "${OUT:?}"
mkdir -p "$W" "$OUT" || exit 1

api() { # method path [json]: the body on stdout, the status in $W/code
	if [ $# -ge 3 ]; then
		curl -sS --max-time 30 -o "$W/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOKEN" \
			-H "Content-Type: application/json" -d "$3" "$URL$2" >"$W/code" 2>"$W/curl.err"
	else
		curl -sS --max-time 30 -o "$W/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOKEN" "$URL$2" >"$W/code" 2>"$W/curl.err"
	fi
	cat "$W/body" 2>/dev/null
}
py() { # expression over d (the JSON on stdin)
	python3 -c "import json,sys
d=json.load(sys.stdin)
print($1)" 2>/dev/null
}

VEER_PID=
SRV_PIDS=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	for p in $SRV_PIDS; do kill "$p" 2>/dev/null; done
	sysctl -qw kernel.bpf_stats_enabled="$STATS_WAS" 2>/dev/null
	echo "panic lines in the daemon logs: $(cat "$OUT"/veer-*.log 2>/dev/null | grep -ci panic)"
}
STATS_WAS=$(sysctl -n kernel.bpf_stats_enabled 2>/dev/null || echo 0)
trap cleanup EXIT
trap 'exit 130' INT TERM

# --- network ---------------------------------------------------------------
for n in cli srv; do
	ip netns add $n
	ip netns exec $n ip link set lo up
done
ip link add lan0 type veth peer name eth0 netns cli
ip link add wan0 type veth peer name eth0 netns srv
for dev in lan0 wan0; do ip link set $dev up; done
ip netns exec cli ip link set eth0 up
ip netns exec cli ip addr add 192.168.1.100/24 dev eth0
ip netns exec cli ip route add default via 192.168.1.1
ip netns exec srv ip link set eth0 up
ip netns exec srv ip addr add 203.0.113.1/24 dev eth0
ip netns exec srv ip addr add 8.8.8.8/32 dev lo
ip addr add 203.0.113.2/24 dev wan0
ip route add default via 203.0.113.1
sysctl -qw net.ipv4.ip_forward=1
# The burst's datagrams have no listener; icmp_ratelimit (per network
# namespace) lets about one port unreachable a second go to the WAN address.
for n in cli srv; do ip netns exec $n ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1; done
ip netns exec srv iperf3 -s -B 8.8.8.8 -p 5201 >"$OUT/iperf-server.log" 2>&1 &
SRV_PIDS=$!
sysctl -qw kernel.bpf_stats_enabled=1
echo "tools: $(iperf3 --version 2>&1 | head -1); kernel $(uname -r); $(nproc) CPUs; $ROUNDS rounds; bursts of $FLOWS flows from $PROCS processes; 4 streams of $RATE kbit/s for $SECS s"

# --- variants ----------------------------------------------------------------
variant_setup() { # name: a fresh directory with its config and plugins
	rm -rf "${W:?}/${1:?}"
	mkdir -p "$W/$1/plugins"
	cp -R "$PLUGINS/lan_core" "$W/$1/plugins/"
	vs_pre=false
	[ "$1" = prealloc ] && vs_pre=true
	cat >"$W/$1/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "api_key": "$TOKEN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/$1/plugins",
  "default_engine": "auto",
  "kernel_maps_preallocate": $vs_pre
}
EOF
}
start_daemon() { # variant
	(cd "$W/$1" && exec "$VEER" -config "$W/$1/config.json" >>"$OUT/veer-$1.log" 2>&1) &
	VEER_PID=$!
	i=0
	until api GET /api/plugins >/dev/null 2>&1 && [ "$(cat "$W/code")" = 200 ]; do
		i=$((i + 1))
		if [ $i -gt 150 ] || ! kill -0 "$VEER_PID" 2>/dev/null; then
			echo "the $1 daemon did not come up"
			tail -20 "$OUT/veer-$1.log" | cut -c1-240
			exit 1
		fi
		sleep 0.2
	done
}
stop_daemon() {
	kill "$VEER_PID" 2>/dev/null
	wait "$VEER_PID" 2>/dev/null
	VEER_PID=
}
lan_apply() {
	api POST /api/plugins/lan_core/actions/apply_network "{\"payload\":{
  \"lan_id\": \"q\", \"bridge\": \"br-lan\", \"ports\": [\"lan0\"], \"addresses\": [\"192.168.1.1/24\"],
  \"mtu\": 1500, \"wan_egress_interface\": \"wan0\", \"protocol\": \"tcp+udp+icmp\", \"auto_egress_nat\": true,
  \"dhcpv4_enabled\": false
}}" >/dev/null
	cat "$W/code"
}
wait_path() {
	i=0
	until ip netns exec cli ping -c1 -W1 8.8.8.8 >/dev/null 2>&1; do
		i=$((i + 1))
		[ $i -ne 25 ] || echo "  lan_core apply_network again: $(lan_apply)"
		[ $i -lt 60 ] || { echo "no path from the client to the server"; tail -5 "$OUT"/veer-*.log | cut -c1-240; exit 1; }
		sleep 0.2
	done
}
# Sums over every engine of a fresh runtime view: flows, NAT mappings
# (nat_map_entries counts exclusive and shared ones) and diag_map_alloc_fail.
view_counts() {
	api GET '/api/kernel/runtime?refresh=1' | python3 -c '
import json, sys
flows = nat = fail = 0
def walk(node):
    global flows, nat, fail
    if isinstance(node, dict):
        if "flows_map_entries" in node:
            flows += node.get("flows_map_entries") or 0
            nat += node.get("nat_map_entries") or 0
            fail += node.get("diag_map_alloc_fail") or 0
        for v in node.values():
            walk(v)
    elif isinstance(node, list):
        for v in node:
            walk(v)
try:
    walk(json.load(sys.stdin))
except Exception:
    pass
print(flows, nat, fail)'
}
# The flow and NAT maps the daemon created, placeholders left out: their
# memory (bytes_memlock), and each with its size and whether it allocates
# per entry (flags bit 0, BPF_F_NO_PREALLOC).
map_memory() {
	bpftool -j map show 2>/dev/null | python3 -c '
import json, sys
names = ("flows_v4", "flows_v6", "nat_ports_v4", "nat_ports_v6", "nat_peers_v4", "nat_peers_v6")
total = 0
kinds = set()
for m in json.load(sys.stdin):
    if m.get("name") in names and m.get("max_entries", 0) > 1:
        total += m.get("bytes_memlock", 0)
        kinds.add("%s:%d/%s" % (m["name"], m["max_entries"], "noprealloc" if m.get("flags", 0) & 1 else "prealloc"))
print(total, ",".join(sorted(kinds)) or "none")'
}
bpf_sample() { # run time (ns) and runs of every TC and XDP program, summed
	bpftool -j prog show 2>/dev/null | python3 -c '
import json, sys
t = n = 0
for p in json.load(sys.stdin):
    if p.get("type") in ("sched_cls", "xdp"):
        t += p.get("run_time_ns", 0)
        n += p.get("run_cnt", 0)
print(t, n)'
}
per_run() { # t0 n0 t1 n1: "<ns per run> <runs>"
	pr_runs=$(($4 - $2))
	pr_ns=$((($3 - $1) * 100 / (pr_runs > 0 ? pr_runs : 1)))
	echo "$((pr_ns / 100)).$(printf %02d $((pr_ns % 100))) $pr_runs"
}
sunreclaim() { # KiB
	awk '$1 == "SUnreclaim:" {print $2}' /proc/meminfo
}
burst() { # round variant
	# shellcheck disable=SC2046 # three fields
	set -- "$1" "$2" $(view_counts)
	b_f0=$5
	b_slab0=$(sunreclaim)
	b_s0=$(bpf_sample)
	b_sent=$(ip netns exec cli python3 "$D/burst.py" 192.168.1.100 8.8.8.8 18000 8 "$FLOWS" 10000 "$PROCS" 2>&1)
	sleep 1
	b_s1=$(bpf_sample)
	b_slab1=$(sunreclaim)
	# shellcheck disable=SC2046 # three fields
	set -- "$1" "$2" $(view_counts)
	# shellcheck disable=SC2086 # two fields each
	b_run=$(per_run $b_s0 $b_s1)
	echo "BURST $1 $2 $(echo "$b_sent" | awk '$1 == "SENT" {print $3}') $b_run flows=$3 nat=$4 alloc_fail=$(($5 - b_f0)) memlock=$(map_memory | cut -d' ' -f1) slab=$((b_slab1 - b_slab0))"
	case $b_sent in SENT*) ;; *) echo "  burst.py: $b_sent" | head -3 ;; esac
}
measure() { # round variant direction (up, down or udp)
	m_opt=
	[ "$3" = down ] && m_opt=-R
	[ "$3" = udp ] && m_opt="-u -l 1200"
	m_s0=$(bpf_sample)
	# shellcheck disable=SC2086 # $m_opt is words or none
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t "$SECS" $m_opt -P 4 -b "${RATE}k" -J >"$OUT/r$1-$2-$3.iperf.json" 2>&1
	m_s1=$(bpf_sample)
	# shellcheck disable=SC2086 # two fields each
	m_sum=sum_received
	[ "$3" = udp ] && m_sum=sum
	echo "AB $1 $2 $3 $(py "round(d['end']['$m_sum']['bits_per_second'] / 1000)" <"$OUT/r$1-$2-$3.iperf.json") $(per_run $m_s0 $m_s1)"
}

[ -d "$PLUGINS/lan_core" ] || { echo "$PLUGINS/lan_core is not staged"; exit 1; }
round=1
while [ "$round" -le "$ROUNDS" ]; do
	order=$VARIANTS
	[ $((round % 2)) -eq 0 ] && order="prealloc ondemand"
	for v in $order; do
		variant_setup "$v"
		start_daemon "$v"
		api POST /api/plugins/lan_core/state '{"enabled":true}' >/dev/null
		sleep 1
		lan_apply >/dev/null
		wait_path
		echo "MAPS $round $v $(map_memory)"
		burst "$round" "$v"
		measure "$round" "$v" up
		measure "$round" "$v" down
		measure "$round" "$v" udp
		stop_daemon
	done
	round=$((round + 1))
done >"$OUT/samples.txt" 2>&1
cat "$OUT/samples.txt"

python3 - "$OUT/samples.txt" "$FLOWS" <<'EOF'
import statistics, sys
bursts, streams, maps = [], [], []
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) >= 11 and f[0] == "BURST":
        kv = dict(x.split("=") for x in f[6:11])
        bursts.append({"variant": f[2], "secs": float(f[3]), "ns": float(f[4]), "runs": int(f[5]),
                       "flows": int(kv["flows"]), "nat": int(kv["nat"]), "fail": int(kv["alloc_fail"]),
                       "memlock": int(kv["memlock"]), "slab": int(kv["slab"])})
    elif len(f) >= 7 and f[0] == "AB":
        streams.append({"variant": f[2], "dir": f[3], "kbit": float(f[4]), "ns": float(f[5]), "runs": int(f[6])})
    elif len(f) >= 5 and f[0] == "MAPS":
        maps.append((f[2], int(f[3]), f[4]))
want = int(sys.argv[2])
checks = []
def check(name, ok, detail):
    checks.append(ok)
    print("%s %s: %s" % ("PASS" if ok else "FAIL", name, detail))
def med(sel, key):
    return statistics.median(r[key] for r in sel)
for variant in ("ondemand", "prealloc"):
    idle = [m for v, m, _ in maps if v == variant]
    kinds = sorted({k for v, _, k in maps if v == variant})
    if idle:
        print("MAPS %-8s idle memlock %.1f MiB: %s" % (variant, statistics.median(idle) / 2**20, " | ".join(kinds)))
    sel = [b for b in bursts if b["variant"] == variant]
    if sel:
        print("MEDIAN burst %-8s %6.3f s  %8.2f ns per run  flows %d  nat %d  alloc_fail %d  memlock %.1f MiB  slab +%.1f MiB  (%d samples)" % (
            variant, med(sel, "secs"), med(sel, "ns"), med(sel, "flows"), med(sel, "nat"), max(b["fail"] for b in sel),
            med(sel, "memlock") / 2**20, med(sel, "slab") / 1024, len(sel)))
    for direction in ("up", "down", "udp"):
        sel = [s for s in streams if (s["variant"], s["dir"]) == (variant, direction)]
        if sel:
            print("MEDIAN %-4s  %-8s %9.0f kbit/s  %7.2f ns per run  (%d samples)" % (direction, variant, med(sel, "kbit"), med(sel, "ns"), len(sel)))
on = [b for b in bursts if b["variant"] == "ondemand"]
pre = [b for b in bursts if b["variant"] == "prealloc"]
check("only the on-demand maps allocate per entry",
      any("noprealloc" in k for v, _, k in maps if v == "ondemand") and not any("noprealloc" in k for v, _, k in maps if v == "prealloc"),
      "; ".join(sorted({k for _, _, k in maps})))
check("no flow or NAT entry went without memory", all(b["fail"] == 0 for b in bursts), "alloc_fail %s" % [b["fail"] for b in bursts])
if on and pre:
    check("the on-demand maps hold every flow of a burst the preallocated ones hold",
          med(on, "flows") >= med(pre, "flows") and med(on, "nat") >= med(pre, "nat"),
          "flows %d/%d, nat %d/%d (%d sent)" % (med(on, "flows"), med(pre, "flows"), med(on, "nat"), med(pre, "nat"), want))
    print("DELTA burst ns per run, ondemand vs prealloc: %+.2f%%" % ((med(on, "ns") / med(pre, "ns") - 1) * 100))
    print("DELTA burst seconds, ondemand vs prealloc: %+.2f%%" % ((med(on, "secs") / med(pre, "secs") - 1) * 100))
for direction in ("up", "down", "udp"):
    a = [s for s in streams if (s["variant"], s["dir"]) == ("ondemand", direction)]
    b = [s for s in streams if (s["variant"], s["dir"]) == ("prealloc", direction)]
    if a and b:
        print("DELTA %s ns per run, ondemand vs prealloc: %+.2f%%" % (direction, (med(a, "ns") / med(b, "ns") - 1) * 100))
print("RESULT pass=%d fail=%d" % (sum(1 for c in checks if c), sum(1 for c in checks if not c)))
EOF
