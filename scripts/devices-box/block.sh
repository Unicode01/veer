#!/bin/sh
# The devices page's actions on a test machine (docs/DEVICES.md 8.6): a
# block through PUT /api/devices/{mac}/policy cuts a live TCP stream and a
# UDP exchange within a second and tears the TCP connection down (the
# server's side is reset, the old connection never comes back), the other
# device carries on, an unblock lets a new connection in at once, and a
# 10 Mbit/s limit set the same way holds. Runs as root inside
# netns_wrap.sh. run.sh starts it ("run.sh block").
#
#   c0 02:..:03:0a 192.168.1.10 -- lan0 \  [br-lan 192.168.1.1]  lan_core,  wan0 -- srv 203.0.113.1
#   c1 02:..:03:0b 192.168.1.11 -- lan1 /                       Egress NAT
#
# usage: block.sh
# environment: RT_VEER (the daemon), RT_PLUGINS (a directory with
# lan_core/), RT_OUT. Every check prints PASS or FAIL; the last line is
# "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${RT_VEER:-$D/veer}
PLUGINS=${RT_PLUGINS:-$D/plugins}
OUT=${RT_OUT:-$D/out-block}
W=${TMPDIR:-/dev/shm}/devblock
PORT=18183
URL=http://127.0.0.1:$PORT
TOKEN=block-box-token-0123456789abcdef
ADMIN=block-box-admin-0123456789abcdef
SRV=203.0.113.1
M0=02:00:00:00:03:0a
M1=02:00:00:00:03:0b

rm -rf "$W" "$OUT"
mkdir -p "$W/d/plugins" "$OUT" || exit 1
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
now() { date +%s.%N; }

VEER_PID=
BG_PIDS=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	for p in $BG_PIDS; do kill "$p" 2>/dev/null; done
	[ -f "$W/iperf.pid" ] && kill "$(cat "$W/iperf.pid")" 2>/dev/null
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	echo "panic lines in the daemon log: $(grep -ci panic "$OUT/veer.log" 2>/dev/null)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
bg() { # log ns args...: flows.py in a namespace, in the background; its
	# pid (ip netns exec execs python) kept for the cleanup
	log=$1
	ns=$2
	shift 2
	ip netns exec "$ns" python3 -u "$D/flows.py" "$@" >"$log" 2>&1 &
	BG_PIDS="$BG_PIDS $!"
}

# --- network -------------------------------------------------------------------
for n in c0 c1 srv; do
	ip netns add $n
	ip netns exec $n ip link set lo up
done
for spec in "lan0 c0 $M0 192.168.1.10" "lan1 c1 $M1 192.168.1.11"; do
	# shellcheck disable=SC2086 # four words
	set -- $spec
	ip link add "$1" type veth peer name eth0 netns "$2"
	ip link set "$1" up
	ip netns exec "$2" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
	ip netns exec "$2" ip link set eth0 address "$3"
	ip netns exec "$2" ethtool -K eth0 gro off >/dev/null 2>&1
	ip netns exec "$2" ip link set eth0 up
	ip netns exec "$2" ip addr add "$4/24" dev eth0
	ip netns exec "$2" ip route add default via 192.168.1.1
done
ip link add wan0 type veth peer name eth0 netns srv
ip netns exec srv ethtool -K eth0 gro off >/dev/null 2>&1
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
  "lan_id": "block", "bridge": "br-lan", "ports": ["lan0", "lan1"],
  "addresses": ["192.168.1.1/24"], "mtu": 1500, "wan_egress_interface": "wan0",
  "protocol": "tcp+udp+icmp", "auto_egress_nat": true, "dhcpv4_enabled": false
}}' >/dev/null
check "lan_core apply_network" "$(cat "$W/code")" 200
for n in c0 c1; do
	ip netns exec $n python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b'n', ('192.168.1.1', 9))"
done
i=0
until [ "$(api GET /api/devices | py "sorted(x['mac'] for x in d['devices'] if 'table' in x.get('sources', []))")" = "['$M0', '$M1']" ]; do
	i=$((i + 1))
	[ $i -lt 50 ] || break
	sleep 0.2
done
check "both clients are in the table" "$(api GET /api/devices | py "sorted(x['mac'] for x in d['devices'] if 'table' in x.get('sources', []))")" "['$M0', '$M1']"

# --- block -------------------------------------------------------------------------
# A tick every 20 ms on one TCP connection per client, a UDP echo every
# 20 ms from c0; 3 s of traffic, then the block of c0.
bg "$W/srv.log" srv ticks 7100
sleep 0.5
bg "$W/watch-c0.log" c0 watch $SRV 7100
bg "$W/watch-c1.log" c1 watch $SRV 7100
bg "$W/udp-c0.log" c0 udpping $SRV 7100
sleep 3
check "c0 and c1 receive ticks before the block" "$(awk 'END {print (NR > 100) ? "yes" : "no (" NR ")"}' "$W/watch-c0.log")/$(awk 'END {print (NR > 100) ? "yes" : "no (" NR ")"}' "$W/watch-c1.log")" yes/yes
before=$(api GET '/api/devices?connections=1' | py "{x['mac']: x.get('connections') for x in d['devices']}")
echo "connections before the block: $before"
t0=$(now)
api PUT "/api/devices/$M0/policy" '{"blocked":true}' >"$OUT/block.json"
t1=$(now)
check "block: HTTP" "$(cat "$W/code")" 200
evicted=$(py "d.get('evicted')" <"$OUT/block.json")
echo "block request $(awk -v a="$t0" -v b="$t1" 'BEGIN {printf "%.0f", (b - a) * 1000}') ms, evicted $evicted"
check "block: the answer says it evicted c0's flows" "$(awk -v e="$evicted" 'BEGIN {print (e + 0 >= 2) ? "yes" : "no"}')" yes
sleep 4
last_tick=$(awk '$2 != "end" {t = $1} END {print t}' "$W/watch-c0.log")
last_echo=$(tail -1 "$W/udp-c0.log")
cut_tcp=$(awk -v a="$t0" -v b="$last_tick" 'BEGIN {printf "%.3f", b - a}')
cut_udp=$(awk -v a="$t0" -v b="$last_echo" 'BEGIN {printf "%.3f", b - a}')
between "the last tick c0 received, seconds after the block request" "$cut_tcp" -1 1
between "the last UDP echo c0 received, seconds after the block request" "$cut_udp" -1 1
srv_end=$(awk '$1 == "end" && $2 ~ /^203\.0\.113\.2:/ {print $3, $4; exit}' "$W/srv.log")
echo "server side of the old connections: $(grep -c '^end' "$W/srv.log") ended: $(grep '^end' "$W/srv.log" | tr '\n' ' ')"
reset_at=$(echo "$srv_end" | awk '{print $2}')
# A send after the RST fails with ECONNRESET, or EPIPE once that was reported.
check "the server's side of c0's connection is reset" "$(echo "$srv_end" | awk '{print ($1 == "ConnectionResetError" || $1 == "BrokenPipeError") ? "yes" : "no (" $1 ")"}')" yes
between "...seconds after the block request" "$(awk -v a="$t0" -v b="${reset_at:-0}" 'BEGIN {printf "%.3f", b - a}')" 0 1
c1_after=$(awk -v t="$t1" '$2 != "end" && $1 > t + 1 {n++} END {print n + 0}' "$W/watch-c1.log")
check "c1 keeps receiving during c0's block (ticks in the 3 s after)" "$(awk -v n="$c1_after" 'BEGIN {print (n >= 120) ? "yes" : "no (" n ")"}')" yes
check "a new connection from c0 while blocked fails" "$(ip netns exec c0 python3 "$D/flows.py" probe $SRV 7100 | cut -d' ' -f1)" fail
# The count is reused for 5 s: the last one was taken before the block.
sleep 1
blocked_conns=$(api GET '/api/devices?connections=1' | py "{x['mac']: x.get('connections') for x in d['devices']}")
check "no flow of c0 while it is blocked" "$(echo "$blocked_conns" | python3 -c "import ast,sys; print(ast.literal_eval(sys.stdin.read())['$M0'])")" 0

# --- unblock -----------------------------------------------------------------------
t2=$(now)
api PUT "/api/devices/$M0/policy" '{"blocked":false}' >"$OUT/unblock.json"
check "unblock: HTTP" "$(cat "$W/code")" 200
check "unblock: no eviction" "$(py "d.get('evicted')" <"$OUT/unblock.json")" None
probe=$(ip netns exec c0 python3 "$D/flows.py" probe $SRV 7100)
echo "new connection after the unblock: $probe"
check "a new connection from c0 right after the unblock" "$(echo "$probe" | cut -d' ' -f1)" ok
between "...milliseconds to its first tick" "$(echo "$probe" | cut -d' ' -f2)" 0 1000
sleep 3
old_after=$(awk -v t="$t0" '$2 != "end" && $1 > t + 1 {n++} END {print n + 0}' "$W/watch-c0.log")
check "the old connection of c0 stays dead after the unblock (ticks received)" "$old_after" 0
udp_back=$(awk -v t="$t2" '$1 > t {n++} END {print n + 0}' "$W/udp-c0.log")
check "c0's UDP echo comes back after the unblock (echoes in 3 s)" "$(awk -v n="$udp_back" 'BEGIN {print (n >= 100) ? "yes" : "no (" n ")"}')" yes
for p in $BG_PIDS; do kill "$p" 2>/dev/null; done
BG_PIDS=
echo "c0 watch log tail: $(tail -2 "$W/watch-c0.log" | tr '\n' ' ')"

# --- limit -------------------------------------------------------------------------
# 10 Mbit/s each way through the API; iperf3 skips the first 2 s (the
# burst allowance, docs/DEVICES.md 5.3). Receiver goodput.
ip netns exec srv iperf3 -s -p 5201 -D -I "$W/iperf.pid" >/dev/null 2>&1
sleep 0.5
api PUT "/api/devices/$M0/policy" '{"upload_kbps":10000,"download_kbps":10000}' >/dev/null
check "limit: HTTP" "$(cat "$W/code")" 200
measure() { # label [-R]: receiver kbit/s over 12 s after the first 2
	ip netns exec c0 iperf3 -c $SRV -p 5201 -t 14 -O 2 "$@" -J >"$OUT/limit$*.json" 2>&1
	py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/limit$*.json"
}
up=$(measure)
down=$(measure -R)
between "upload at a 10 Mbit/s limit, kbit/s" "$up" 9000 10500
between "download at a 10 Mbit/s limit, kbit/s" "$down" 9000 10500
api DELETE "/api/devices/$M0/policy" >/dev/null
check "clear: HTTP" "$(cat "$W/code")" 200
free=$(ip netns exec c0 iperf3 -c $SRV -p 5201 -t 4 -J 2>/dev/null | py "round(d['end']['sum_received']['bits_per_second'] / 1000)")
check "without the limit c0 uploads above 50 Mbit/s" "$(awk -v k="$free" 'BEGIN {print (k > 50000) ? "yes" : "no (" k " kbit/s)"}')" yes
grep -i "evict" "$OUT/veer.log" | cut -c1-200 | tail -5

echo "RESULT pass=$pass fail=$fail"
