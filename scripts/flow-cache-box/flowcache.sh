#!/bin/sh
# A plugin hook that only needs new flows keeps the TC flow cache
# (docs/FLOW-CACHE-HOOKS.md, section 7): throughput and time per
# program run on a LAN whose ports carry a pre_forward hook, with the hook
# declared flow_cache: "new_flows", with the same hook declared plainly, with
# the hook attached to an interface no traffic uses ("elsewhere": what the
# plugin pipeline costs these ports by being there at all), and with no hook.
# Runs as root inside netns_wrap.sh. run.sh starts it ("run.sh cache").
#
#   A  cli 192.168.1.100 -- lan0 \
#                                [br-lan 192.168.1.1]  wan0 ------- eth0  srv
#   B  cl2 192.168.1.101 -- lan1 /                203.0.113.2     203.0.113.1, 8.8.8.8
#
# The hook is the packet_observer example plugin (it counts the packets it
# sees in a per-CPU map and passes them on), attached to lan0 and lan1.
#
# The variants take turns, each in a daemon of its own, and each round starts
# one variant further (none elsewhere newflows plain, elsewhere newflows plain
# none, ...), so
# drift of the machine and the place in the order fall on all of them alike.
# The load is A uploading and then downloading over 4 TCP connections with
# segmentation offload off at both ends, so the router handles one packet per
# run: first as fast as the machine goes ("sat": the throughput figure), then
# at a fixed rate ("paced": the time per run, from the kernel's program
# statistics summed over the TC programs).
#
# usage: flowcache.sh
# environment: FC_VEER (the daemon), FC_PLUGINS (a directory with lan_core/),
# FC_OBSERVER (the packet_observer plugin directory with packet_observer.o
# built on this machine and lib/), FC_OUT, FC_ROUNDS (5), FC_SECS (8),
# FC_RATE (kbit/s for each of the 4 paced streams, 50000), FC_VARIANTS
# (none elsewhere newflows plain), FC_LOADS (sat paced).
# Lines "AB <round> <variant> <load> <direction> <kbit/s> <ns per run> <runs>
# hits=<n> lan_rx=<n> wan_rx=<n> hook=<n>" are the samples: hits is the growth
# of diag_flow_cache_hit, lan_rx and wan_rx the packets that entered the LAN
# ports and the WAN port, hook the packets the hook counted. The last line is
# "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${FC_VEER:-$D/veer}
PLUGINS=${FC_PLUGINS:-$D/plugins}
OBSERVER=${FC_OBSERVER:-$D/tp/packet_observer}
OUT=${FC_OUT:-$D/out-cache}
ROUNDS=${FC_ROUNDS:-5}
SECS=${FC_SECS:-8}
RATE=${FC_RATE:-50000}
W=${TMPDIR:-/dev/shm}/fccache
PORT=18171
URL=http://127.0.0.1:$PORT
TOKEN=fc-cache-token-0123456789abcdef
ADMIN=fc-cache-admin-0123456789abcdef
VARIANTS=${FC_VARIANTS:-none elsewhere newflows plain}
LOADS=${FC_LOADS:-sat paced}

rm -rf "$W" "$OUT"
mkdir -p "$W" "$OUT" || exit 1

api() { # method path [json]: the body on stdout, the status in $W/code
	if [ $# -ge 3 ]; then
		curl -sS --max-time 30 -o "$W/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOKEN" \
			-H "X-Veer-Plugin-Admin: $ADMIN" -H "Content-Type: application/json" -d "$3" "$URL$2" >"$W/code" 2>"$W/curl.err"
	else
		curl -sS --max-time 30 -o "$W/body" -w '%{http_code}' -X "$1" -H "Authorization: Bearer $TOKEN" \
			-H "X-Veer-Plugin-Admin: $ADMIN" "$URL$2" >"$W/code" 2>"$W/curl.err"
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
for n in cli cl2 srv; do
	ip netns add $n
	ip netns exec $n ip link set lo up
done
ip link add lan0 type veth peer name eth0 netns cli
ip link add lan1 type veth peer name eth0 netns cl2
ip link add wan0 type veth peer name eth0 netns srv
# Where the "elsewhere" variant puts the hook: a link nothing is sent through.
ip link add idle0 type veth peer name idle1
ip link set idle1 up
for dev in lan0 lan1 wan0 idle0; do ip link set $dev up; done
ip netns exec cli ip link set eth0 up
ip netns exec cli ip addr add 192.168.1.100/24 dev eth0
ip netns exec cli ip route add default via 192.168.1.1
ip netns exec cl2 ip link set eth0 up
ip netns exec cl2 ip addr add 192.168.1.101/24 dev eth0
ip netns exec cl2 ip route add default via 192.168.1.1
ip netns exec srv ip link set eth0 up
ip netns exec srv ip addr add 203.0.113.1/24 dev eth0
ip netns exec srv ip addr add 8.8.8.8/32 dev lo
ip addr add 203.0.113.2/24 dev wan0
ip route add default via 203.0.113.1
sysctl -qw net.ipv4.ip_forward=1
# One packet per run: no segmentation offload at the ends, no GRO.
for n in cli srv; do ip netns exec $n ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1; done
ip netns exec srv iperf3 -s -B 8.8.8.8 -p 5201 >"$OUT/iperf-server.log" 2>&1 &
SRV_PIDS=$!
sysctl -qw kernel.bpf_stats_enabled=1
echo "tools: $(iperf3 --version 2>&1 | head -1); kernel $(uname -r); $(nproc) CPUs; $ROUNDS rounds of $SECS s; paced: 4 streams of $RATE kbit/s"

# --- variants ----------------------------------------------------------------
variant_setup() { # name: its own directory, config and plugin copies
	mkdir -p "$W/$1/plugins"
	cp -R "$PLUGINS/lan_core" "$W/$1/plugins/"
	if [ "$1" != none ]; then
		cp -R "$OBSERVER" "$W/$1/plugins/packet_observer"
		python3 - "$W/$1/plugins/packet_observer/plugin.json" "$1" <<'EOF' || exit 1
import json, sys
path, variant = sys.argv[1], sys.argv[2]
manifest = json.load(open(path))
hooks = manifest["control"]["register"]["pipeline_attach"]
assert len(hooks) == 1, hooks
hooks[0]["interfaces"] = ["idle0"] if variant == "elsewhere" else ["lan0", "lan1"]
hooks[0].pop("flow_cache", None)
if variant == "newflows":
    hooks[0]["flow_cache"] = "new_flows"
json.dump(manifest, open(path, "w"), indent=2)
EOF
	fi
	cat >"$W/$1/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/$1/plugins",
  "default_engine": "auto"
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
  \"lan_id\": \"q\", \"bridge\": \"br-lan\", \"ports\": [\"lan0\", \"lan1\"], \"addresses\": [\"192.168.1.1/24\"],
  \"mtu\": 1500, \"wan_egress_interface\": \"wan0\", \"protocol\": \"tcp+udp+icmp\", \"auto_egress_nat\": true,
  \"dhcpv4_enabled\": false
}}" >/dev/null
	cat "$W/code"
}
path_up() {
	ip netns exec cli ping -c1 -W1 8.8.8.8 >/dev/null 2>&1 && ip netns exec cl2 ping -c1 -W1 8.8.8.8 >/dev/null 2>&1
}
wait_path() {
	i=0
	until path_up; do
		i=$((i + 1))
		[ $i -ne 25 ] || echo "  lan_core apply_network again: $(lan_apply)"
		[ $i -lt 60 ] || { echo "no path from the clients to the server"; tail -5 "$OUT"/veer-*.log | cut -c1-240; exit 1; }
		sleep 0.2
	done
}
# How the daemon shows the observer's hook: every object of the plugin list
# that names the hook, cut short.
hook_view() {
	api GET /api/plugins | python3 -c '
import json, sys
found = []
def walk(node):
    if isinstance(node, dict):
        if node.get("id") == "observe-ingress" or node.get("hook_id") == "observe-ingress":
            found.append({k: v for k, v in node.items() if not isinstance(v, (dict, list)) or k in ("interfaces", "policy")})
        for v in node.values():
            walk(v)
    elif isinstance(node, list):
        for v in node:
            walk(v)
walk(json.load(sys.stdin))
seen = []
for f in found:
    if f not in seen:
        seen.append(f)
for f in seen[:4]:
    print("  hook: " + json.dumps(f, sort_keys=True)[:400])
if not seen:
    print("  hook: not in the plugin list")'
}
plugin_state() { # id: enabled and runtime state words of the plugin list
	api GET /api/plugins | python3 -c '
import json, sys
d = json.load(sys.stdin)
items = d.get("plugins") if isinstance(d, dict) else d
for p in items or []:
    if p.get("id") == sys.argv[1]:
        print(" ".join("%s=%s" % (k, p.get(k)) for k in ("enabled", "state", "status", "runtime_state", "error", "last_error") if p.get(k) not in (None, "")))
        break
else:
    print("not listed")' "$1"
}
# The growth counter of the flow cache: every diag_flow_cache_hit of the
# runtime view, summed.
cache_hits() {
	api GET /api/kernel/runtime | python3 -c '
import json, sys
total = 0
def walk(node):
    global total
    if isinstance(node, dict):
        v = node.get("diag_flow_cache_hit")
        if isinstance(v, int):
            total += v
        for v in node.values():
            walk(v)
    elif isinstance(node, list):
        for v in node:
            walk(v)
try:
    walk(json.load(sys.stdin))
except Exception:
    pass
print(total)'
}
# The packets the observer counted: its one-entry per-CPU map, summed.
hook_count() {
	bpftool -j map dump name packet_count 2>/dev/null | python3 -c '
import json, sys
total = 0
try:
    data = json.load(sys.stdin)
except Exception:
    data = []
if isinstance(data, dict):
    data = [data]
def number(v):
    if isinstance(v, int):
        return v
    if isinstance(v, list):
        return int.from_bytes(bytes(int(b, 16) for b in v), "little")
    return 0
for maps in data:
    entries = maps if isinstance(maps, list) else [maps]
    for e in entries:
        if not isinstance(e, dict):
            continue
        src = e.get("formatted") or e
        for cpu in src.get("values") or []:
            total += number(cpu.get("value"))
print(total)'
}
rx() { # interfaces: packets received, summed
	rx_n=0
	for rx_dev in "$@"; do rx_n=$((rx_n + $(cat /sys/class/net/"$rx_dev"/statistics/rx_packets))); done
	echo "$rx_n"
}
# The TC programs a daemon loaded: how many, and their translated and
# compiled sizes in bytes.
bpf_sizes() {
	bpftool -j prog show 2>/dev/null | python3 -c '
import json, sys
progs = [p for p in json.load(sys.stdin) if p.get("type") == "sched_cls"]
print("%d programs, %d bytes translated, %d bytes compiled" % (len(progs), sum(p.get("bytes_xlated", 0) for p in progs), sum(p.get("bytes_jited", 0) for p in progs)))'
}
# The variants in the order of a round: each round starts one further, so a
# variant is measured in every place of the order equally often.
round_order() { # round
	ro_n=$(( ($1 - 1) % $(echo "$VARIANTS" | wc -w) ))
	ro_list=$VARIANTS
	while [ "$ro_n" -gt 0 ]; do
		# shellcheck disable=SC2086 # the words of the list
		set -- $ro_list
		ro_first=$1
		shift
		ro_list="$* $ro_first"
		ro_n=$((ro_n - 1))
	done
	echo "$ro_list"
}
# Run time (ns) and runs of every TC program, summed.
bpf_sample() {
	bpftool -j prog show 2>/dev/null | python3 -c '
import json, sys
t = n = 0
for p in json.load(sys.stdin):
    if p.get("type") == "sched_cls":
        t += p.get("run_time_ns", 0)
        n += p.get("run_cnt", 0)
print(t, n)'
}
measure() { # round variant load direction
	m_rev=
	[ "$4" = down ] && m_rev=-R
	m_rate=
	[ "$3" = paced ] && m_rate="-b ${RATE}k"
	m_h0=$(cache_hits)
	m_k0=$(hook_count)
	m_l0=$(rx lan0 lan1)
	m_w0=$(rx wan0)
	m_s0=$(bpf_sample)
	# shellcheck disable=SC2086 # $m_rev and $m_rate are words or none
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t "$SECS" $m_rev -P 4 $m_rate -J >"$OUT/r$1-$2-$3-$4.iperf.json" 2>&1
	m_s1=$(bpf_sample)
	m_w1=$(rx wan0)
	m_l1=$(rx lan0 lan1)
	m_k1=$(hook_count)
	m_h1=$(cache_hits)
	m_tail="hits=$((m_h1 - m_h0)) lan_rx=$((m_l1 - m_l0)) wan_rx=$((m_w1 - m_w0)) hook=$((m_k1 - m_k0))"
	# shellcheck disable=SC2086 # two fields each
	set -- "$1" "$2" "$3" "$4" $m_s0 $m_s1
	m_runs=$(($8 - $6))
	m_ns=$(( ($7 - $5) * 100 / (m_runs > 0 ? m_runs : 1) ))
	echo "AB $1 $2 $3 $4 $(py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/r$1-$2-$3-$4.iperf.json") $((m_ns / 100)).$(printf %02d $((m_ns % 100))) $m_runs $m_tail"
}

[ -d "$PLUGINS/lan_core" ] || { echo "$PLUGINS/lan_core is not staged"; exit 1; }
[ -f "$OBSERVER/packet_observer.o" ] || { echo "$OBSERVER/packet_observer.o is not built"; exit 1; }
for v in $VARIANTS; do
	variant_setup "$v"
	start_daemon "$v"
	echo "$v: kernel dataplane unavailable lines: $(grep -c 'kernel dataplane unavailable' "$OUT/veer-$v.log")"
	api POST /api/plugins/lan_core/state '{"enabled":true}' >/dev/null
	sleep 1
	echo "$v: lan_core apply_network: HTTP $(lan_apply)"
	if [ "$v" != none ]; then
		api POST /api/plugins/packet_observer/state '{"enabled":true}' >/dev/null
		echo "$v: packet_observer enable: HTTP $(cat "$W/code"); $(plugin_state packet_observer)"
		sleep 1
	fi
	wait_path
	if [ "$v" != none ]; then
		hook_view
		echo "$v: packet_observer: $(plugin_state packet_observer)"
	fi
	echo "$v: $(bpf_sizes)"
	stop_daemon
done

round=1
while [ "$round" -le "$ROUNDS" ]; do
	for v in $(round_order "$round"); do
		start_daemon "$v"
		wait_path
		ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 2 -P 4 >/dev/null 2>&1
		for load in $LOADS; do
			measure "$round" "$v" "$load" up
			measure "$round" "$v" "$load" down
		done
		stop_daemon
	done
	round=$((round + 1))
done >"$OUT/samples.txt" 2>&1
cat "$OUT/samples.txt"

python3 - "$OUT/samples.txt" <<'EOF'
import statistics, sys
rows = []
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) >= 12 and f[0] == "AB":
        extra = dict(x.split("=") for x in f[8:12])
        rows.append({"variant": f[2], "load": f[3], "dir": f[4], "kbit": float(f[5]), "ns": float(f[6]), "runs": int(f[7]),
                     "hits": int(extra["hits"]), "lan_rx": int(extra["lan_rx"]), "wan_rx": int(extra["wan_rx"]), "hook": int(extra["hook"])})
def pick(variant, load, direction):
    return [r for r in rows if (r["variant"], r["load"], r["dir"]) == (variant, load, direction)]
def med(sel, key):
    return statistics.median(r[key] for r in sel) if sel else None
checks = []
def check(name, ok, detail):
    checks.append(ok)
    print("%s %s: %s" % ("PASS" if ok else "FAIL", name, detail))
for load in ("sat", "paced"):
    for direction in ("up", "down"):
        for variant in ("none", "elsewhere", "newflows", "plain"):
            sel = pick(variant, load, direction)
            if not sel:
                continue
            entered = [r["lan_rx"] + r["wan_rx"] for r in sel]
            print("MEDIAN %-8s %-5s %-4s %9.0f kbit/s (min %.0f, max %.0f)  %7.2f ns per run  cache hits %5.1f%% of the packets  hook saw %5.1f%% of the LAN ports' packets  (%d samples)" % (
                variant, load, direction, med(sel, "kbit"), min(r["kbit"] for r in sel), max(r["kbit"] for r in sel), med(sel, "ns"),
                100 * statistics.median(r["hits"] / max(e, 1) for r, e in zip(sel, entered)),
                100 * statistics.median(r["hook"] / max(r["lan_rx"], 1) for r in sel), len(sel)))
for load, key, unit in (("sat", "kbit", "throughput"), ("sat", "ns", "ns per run"), ("paced", "ns", "ns per run")):
    for direction in ("up", "down"):
        for against in ("none", "elsewhere"):
            base = med(pick(against, load, direction), key)
            for variant in ("elsewhere", "newflows", "plain"):
                value = med(pick(variant, load, direction), key)
                if base and value and variant != against:
                    print("DELTA %s vs %s, %s %s, %s: %+.2f%%" % (variant, against, load, direction, unit, (value / base - 1) * 100))
# The rig itself: the plain hook sits where the upload enters.
sel = pick("plain", "sat", "up")
if sel:
    share = statistics.median(r["hook"] / max(r["lan_rx"], 1) for r in sel)
    check("a plain hook sees the packets that enter the LAN ports", share >= 0.9, "%.1f%% of them" % (100 * share))
for direction in ("up", "down"):
    none, new, plain = (pick(v, "sat", direction) for v in ("none", "newflows", "plain"))
    if none and new:
        base, value = med(none, "kbit"), med(new, "kbit")
        check("throughput with a new_flows hook within 3%% of no hook, %s" % direction, abs(value / base - 1) <= 0.03,
              "%.0f against %.0f kbit/s (%+.2f%%)" % (value, base, (value / base - 1) * 100))
for load in ("sat", "paced"):
    for direction in ("up", "down"):
        none, new, plain = (pick(v, load, direction) for v in ("none", "newflows", "plain"))
        if not (none and new):
            continue
        hit_none = statistics.median(r["hits"] / max(r["lan_rx"] + r["wan_rx"], 1) for r in none)
        hit_new = statistics.median(r["hits"] / max(r["lan_rx"] + r["wan_rx"], 1) for r in new)
        check("the flow cache serves a LAN with a new_flows hook as it serves one with no hook, %s %s" % (load, direction),
              min(r["hits"] for r in new) > 0 and hit_new >= 0.9 * hit_none,
              "hits on %.1f%% of the packets against %.1f%%" % (100 * hit_new, 100 * hit_none))
        seen = statistics.median(r["hook"] / max(r["lan_rx"], 1) for r in new)
        check("a new_flows hook still runs and sees a small part of the packets, %s %s" % (load, direction),
              min(r["hook"] for r in new) > 0 and seen < 0.5, "%.2f%% of the LAN ports' packets, %d at least" % (100 * seen, min(r["hook"] for r in new)))
        if plain:
            hit_plain = statistics.median(r["hits"] / max(r["lan_rx"] + r["wan_rx"], 1) for r in plain)
            print("NOTE plain hook, %s %s: cache hits on %.1f%% of the packets" % (load, direction, 100 * hit_plain))
print("RESULT pass=%d fail=%d" % (sum(1 for c in checks if c), sum(1 for c in checks if not c)))
EOF
