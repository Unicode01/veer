#!/bin/sh
# The devices page's numbers on a test machine (docs/DEVICES.md 7.7): the
# connection counts of GET /api/devices?connections=1 against connections
# held open, the page's rates (counter change over sampled_at_ms) against
# the wire, and the daemon's CPU while the page polls, with and without
# 15000 flows in the table. Runs as root inside netns_wrap.sh. run.sh starts
# it ("run.sh rates").
#
#   c0 02:..:02:0a 192.168.1.10 -- lan0 \
#   c1 02:..:02:0b 192.168.1.11 -- lan1  [br-lan 192.168.1.1]  lan_core,  wan0 -- srv 203.0.113.1
#   c2 02:..:02:0c 192.168.1.12 -- lan2 /                       Egress NAT
#
# Every veth has its offloads off, so one packet is one frame and a port's
# counters are the wire: the IPv4 bytes are bytes - 14 * packets. The
# clients have no IPv6, so their ports carry IPv4 and a few ARP frames only.
#
# usage: rates.sh
# environment: RT_VEER (the daemon), RT_PLUGINS (a directory with
# lan_core/), RT_OUT. Every check prints PASS or FAIL; the last line is
# "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${RT_VEER:-$D/veer}
PLUGINS=${RT_PLUGINS:-$D/plugins}
OUT=${RT_OUT:-$D/out-rates}
W=${TMPDIR:-/dev/shm}/devrates
PORT=18182
URL=http://127.0.0.1:$PORT
TOKEN=rates-box-token-0123456789abcdef
ADMIN=rates-box-admin-0123456789abcdef
SRV=203.0.113.1
M0=02:00:00:00:02:0a
M1=02:00:00:00:02:0b
M2=02:00:00:00:02:0c
HZ=$(getconf CLK_TCK)

rm -rf "$W" "$OUT"
mkdir -p "$W/d/plugins" "$OUT" || exit 1
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { # what got want
	if [ "$2" = "$3" ]; then ok "$1: $2"; else bad "$1: got $2, want $3"; fi
}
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
SRV_PID=
HOLD_PIDS=
stop_iperf() { # the iperf3 servers this script started, by their pid files
	for f in "$W"/iperf-*.pid; do
		[ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null
		rm -f "$f"
	done
}
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	touch "$W/release"
	for p in $HOLD_PIDS; do kill "$p" 2>/dev/null; done
	stop_iperf
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	[ -z "$SRV_PID" ] || kill "$SRV_PID" 2>/dev/null
	echo "panic lines in the daemon log: $(grep -ci panic "$OUT/veer.log" 2>/dev/null)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

offloads_off() { # [ns] dev
	if [ $# -eq 2 ]; then
		ip netns exec "$1" ethtool -K "$2" tso off gso off gro off tx-checksumming off >/dev/null 2>&1
	else
		ethtool -K "$1" tso off gso off gro off tx-checksumming off >/dev/null 2>&1
	fi
}

# --- network -------------------------------------------------------------------
for n in c0 c1 c2 srv; do
	ip netns add $n
	ip netns exec $n ip link set lo up
done
for spec in "lan0 c0 $M0 192.168.1.10" "lan1 c1 $M1 192.168.1.11" "lan2 c2 $M2 192.168.1.12"; do
	# shellcheck disable=SC2086 # four words
	set -- $spec
	ip link add "$1" type veth peer name eth0 netns "$2"
	offloads_off "$1"
	ip link set "$1" up
	ip netns exec "$2" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
	ip netns exec "$2" ip link set eth0 address "$3"
	offloads_off "$2" eth0
	ip netns exec "$2" ip link set eth0 up
	ip netns exec "$2" ip addr add "$4/24" dev eth0
	ip netns exec "$2" ip route add default via 192.168.1.1
done
ip link add wan0 type veth peer name eth0 netns srv
offloads_off wan0
offloads_off srv eth0
ip link set wan0 up
ip netns exec srv ip link set eth0 up
ip netns exec srv ip addr add $SRV/24 dev eth0
ip addr add 203.0.113.2/24 dev wan0
sysctl -qw net.ipv4.ip_forward=1
echo "tools: kernel $(uname -r); $(python3 --version 2>&1); $(iperf3 --version | head -1); CPUs $(nproc)"

# --- daemon ------------------------------------------------------------------------
cp -R "$PLUGINS/lan_core" "$W/d/plugins/"
cat >"$W/d/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/d/plugins",
  "default_engine": "auto",
  "device_table": true
}
EOF
(cd "$W/d" && exec "$VEER" -config "$W/d/config.json" >>"$OUT/veer.log" 2>&1) &
VEER_PID=$!
i=0
until api GET /api/plugins >/dev/null 2>&1 && [ "$(cat "$W/code")" = 200 ]; do
	i=$((i + 1))
	if [ $i -gt 150 ] || ! kill -0 "$VEER_PID" 2>/dev/null; then
		echo "the daemon did not come up"
		tail -20 "$OUT/veer.log" | cut -c1-240
		exit 1
	fi
	sleep 0.2
done
api POST /api/plugins/lan_core/state '{"enabled":true}' >/dev/null
echo "lan_core enable: HTTP $(cat "$W/code")"
sleep 1
api POST /api/plugins/lan_core/actions/apply_network '{"payload":{
  "lan_id": "rates", "bridge": "br-lan", "ports": ["lan0", "lan1", "lan2"],
  "addresses": ["192.168.1.1/24"], "mtu": 1500, "wan_egress_interface": "wan0",
  "protocol": "tcp+udp+icmp", "auto_egress_nat": true, "dhcpv4_enabled": false
}}' >/dev/null
check "lan_core apply_network" "$(cat "$W/code")" 200
offloads_off br-lan

# The router learns each client from its ARP for the gateway: a datagram to
# the router itself makes no forwarded flow.
for n in c0 c1 c2; do
	ip netns exec $n python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'n', ('192.168.1.1', 9))"
done
i=0
until [ "$(api GET /api/devices | py "sorted(x['mac'] for x in d['devices'] if 'table' in x.get('sources', []))")" = "['$M0', '$M1', '$M2']" ]; do
	i=$((i + 1))
	[ $i -lt 50 ] || break
	sleep 0.2
done
check "the three clients are in the table" "$(api GET /api/devices | py "sorted(x['mac'] for x in d['devices'] if 'table' in x.get('sources', []))")" "['$M0', '$M1', '$M2']"
check "no connection yet" "$(api GET '/api/devices?connections=1' | py "[x.get('connections') for x in d['devices']]")" "[0, 0, 0]"

# --- connections held open ------------------------------------------------------------
ip netns exec srv python3 "$D/flows.py" serve 7000 &
SRV_PID=$!
sleep 0.5
hold() { # ns tcp udp
	(n=0
	until ip netns exec "$1" python3 "$D/flows.py" hold $SRV 7000 "$2" "$3" "$W/release" >"$W/hold-$1.out" 2>"$W/hold-$1.err"; do
		n=$((n + 1))
		[ $n -lt 10 ] || exit 1
		[ -f "$W/release" ] && exit 1
		sleep 1
	done) &
	HOLD_PIDS="$HOLD_PIDS $!"
}
hold c0 5 3
hold c1 2 1
i=0
until grep -q held "$W/hold-c0.out" 2>/dev/null && grep -q held "$W/hold-c1.out" 2>/dev/null; do
	i=$((i + 1))
	[ $i -lt 100 ] || break
	sleep 0.2
done
check "the clients hold their connections" "$(cat "$W/hold-c0.out" "$W/hold-c1.out" 2>/dev/null | tr '\n' ' ')" "held 5 3 held 2 1 "
# The count is kept 5 s: wait for one taken after the connections opened.
want="{'$M0': 8, '$M1': 3, '$M2': 0}"
i=0
while :; do
	got=$(api GET '/api/devices?connections=1' | py "{x['mac']: x.get('connections') for x in d['devices']}")
	[ "$got" = "$want" ] && break
	i=$((i + 1))
	[ $i -lt 24 ] || break
	sleep 0.5
done
check "connections: c0 5 TCP + 3 UDP, c1 2 TCP + 1 UDP, c2 none" "$got" "$want"
touch "$W/release"
for p in $HOLD_PIDS; do wait "$p" 2>/dev/null; done
HOLD_PIDS=

# --- rates --------------------------------------------------------------------------
# Paced TCP of a different rate per device and direction, for 75 s; the page
# polls every 5 s from the 5th second: 12 windows of 5 s.
for p in 5201 5202 5203 5204 5205 5206; do
	ip netns exec srv iperf3 -s -p $p -D -I "$W/iperf-$p.pid" >/dev/null 2>&1
done
sleep 0.5
run_iperf() { # ns port rate [-R]
	ns=$1
	port=$2
	rate=$3
	shift 3
	ip netns exec "$ns" iperf3 -c $SRV -p "$port" -b "$rate" -t 75 "$@" >"$W/iperf-$ns-$port.out" 2>&1 &
	IPERF_PIDS="$IPERF_PIDS $!"
}
IPERF_PIDS=
run_iperf c0 5201 40M
run_iperf c0 5202 15M -R
run_iperf c1 5203 8M
run_iperf c1 5204 60M -R
run_iperf c2 5205 3M
run_iperf c2 5206 5M -R
sleep 5
python3 "$D/rates.py" "$URL" "$TOKEN" 13 5 "$M0=lan0" "$M1=lan1" "$M2=lan2" >"$OUT/rates.txt" 2>&1
cat "$OUT/rates.txt"
maxerr=$(awk '/^MAXERR/ {print $2}' "$OUT/rates.txt")
totalerr=$(awk '/^TOTALERR/ {print $2}' "$OUT/rates.txt")
check "every 5 s window of every device and direction within 2% of the wire" "$(awk -v e="${maxerr:-100}" 'BEGIN {print (e <= 2.0) ? "yes" : "no (" e "%)"}')" yes
check "byte totals over the minute within 0.5% of the wire" "$(awk -v e="${totalerr:-100}" 'BEGIN {print (e <= 0.5) ? "yes" : "no (" e "%)"}')" yes
echo "connections while iperf3 runs (two per session: control and data): $(grep '^CONNECTIONS' "$OUT/rates.txt")"
for p in $IPERF_PIDS; do wait "$p"; done
echo "iperf3 retransmits (sender): $(cat "$W"/iperf-*.out | awk '/sender/ {print $(NF-1)}' | tr '\n' ' ')"
stop_iperf

# --- CPU while the page is open -------------------------------------------------------
cpu_ticks() { # the daemon and its children: utime + stime
	t=0
	for p in $VEER_PID $(pgrep -P "$VEER_PID"); do
		s=$(awk '{print $14 + $15}' "/proc/$p/stat" 2>/dev/null)
		t=$((t + ${s:-0}))
	done
	echo $t
}
window() { # label query: 60 s, polling every 5 s with query, or not at all for "idle"
	t0=$(cpu_ticks)
	s0=$(date +%s.%N)
	if [ "$2" = idle ]; then
		sleep 60
	else
		n=0
		while [ $n -lt 12 ]; do
			api GET "/api/devices$2" >/dev/null
			n=$((n + 1))
			sleep 5
		done
	fi
	t1=$(cpu_ticks)
	s1=$(date +%s.%N)
	awk -v a="$t0" -v b="$t1" -v s="$s0" -v e="$s1" -v hz="$HZ" -v l="$1" 'BEGIN {printf "CPU %-44s %.3f%% of one CPU (%d ticks in %.1f s)\n", l, (b - a) / hz / (e - s) * 100, b - a, e - s}'
}
one_request() { # query: one request's time in ms
	curl -sS --max-time 30 -o /dev/null -w '%{time_total}' -H "Authorization: Bearer $TOKEN" "$URL/api/devices$1" | awk '{printf "%.1f", $1 * 1000}'
}
sleep 10
window "idle" idle
window "page polling without connections" ""
window "page polling with connections=1" "?connections=1"
burst() {
	ip netns exec c0 python3 "$D/flows.py" burst $SRV 7000 15000 10000
}
echo "burst: $(burst)"
sleep 6
got=$(api GET '/api/devices?connections=1' | py "{x['mac']: x.get('connections') for x in d['devices']}")
echo "connections after 15000 UDP flows from c0: $got"
check "c0 counts its 15000 UDP flows" "$(echo "$got" | python3 -c "import ast,sys; print(ast.literal_eval(sys.stdin.read())['$M0'] >= 15000)")" True
sleep 5
echo "one request with connections=1 over 15000 flows (a new count): $(one_request '?connections=1') ms; without: $(one_request '') ms"
echo "burst: $(burst)"
window "15000 flows, idle" idle
echo "burst: $(burst)"
window "15000 flows, page polling with connections=1" "?connections=1"
echo "burst: $(burst)"
window "15000 flows, page polling without connections" ""
echo "connections at the end: $(api GET '/api/devices?connections=1' | py "{x['mac']: x.get('connections') for x in d['devices']}")"

echo "RESULT pass=$pass fail=$fail"
