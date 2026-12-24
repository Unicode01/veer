#!/bin/sh
# SQM acceptance of the qos plugin on the test box (docs/plugins/qos/DESIGN.md,
# section 3.7). Runs as root inside netns_wrap.sh (a private network and
# mount namespace), so nothing here touches the host's network. run.sh
# starts it and lists what has to be staged.
#
#   cli 192.168.1.100 -- lan0 \                                              srv
#                              [br-lan 192.168.1.1]  wan0 -- i0 [isp] i1 -- eth0
#   cl2 192.168.1.101 -- lan1 /                203.0.113.2          203.0.113.1, 8.8.8.8
#
# isp is the line: a bridge whose two ports each send through a token
# bucket with a deep queue, 100 Mbit/s towards the router and 20 Mbit/s
# towards the server, about 600 ms of queue each. That is what a modem and
# the provider's end of a line do, and why a loaded line answers late.
# The router is this namespace: a real daemon, lan_core (bridge and egress
# NAT) and qos. Two kinds of WAN (QOS_WAN):
#
#   ipoe   wan0 has a static address; the line is given to qos by
#          interface name (wan0), link "ethernet"
#   pppoe  srv runs accel-ppp (/opt/accel-ppp, as scripts/router-bench
#          builds it), pppoe_client dials through wan_core; the line is
#          given to qos as WAN Core's record "rb", link "auto"
#
# usage: sqm.sh
# environment: QOS_VEER (the daemon), QOS_PLUGINS (a directory with
# lan_core/ and qos/, for pppoe also wan_core/ and pppoe_client/, each
# plugin.json, ui/ and lib/<triple>/), QOS_OUT (where logs are kept),
# QOS_WAN (ipoe), QOS_PARTS (base sqm fair up class path rate state idle),
# QOS_LOAD_SECS (40) and QOS_LOAD_STREAMS (16): how long and with how many
# TCP streams the line is loaded in the base and sqm parts. (With 8 streams
# for 20 s TCP has not filled the download queue yet: the unshaped line
# answers 84 ms late then, 172 ms with these.)
# Every check prints PASS or FAIL; the last line is "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
. "$D/pppoe.sh"
VEER=${QOS_VEER:-$D/veer}
PLUGINS=${QOS_PLUGINS:-$D/plugins}
OUT=${QOS_OUT:-$D/out-sqm}
PARTS=${QOS_PARTS:-base sqm fair up class path rate state idle}
WAN=${QOS_WAN:-ipoe}
SECS=${QOS_LOAD_SECS:-40}
STREAMS=${QOS_LOAD_STREAMS:-16}
W=${TMPDIR:-/dev/shm}/qossqm
PORT=18155
URL=http://127.0.0.1:$PORT
TOKEN=qos-sqm-token-0123456789abcdef
ADMIN=qos-sqm-admin-0123456789abcdef
# The line, and what qos is told about it (kbit/s): 95% of the line.
LINE_UP=20
LINE_DOWN=100
SET_UP=19000
SET_DOWN=95000
# What the link adds to every packet's IP length in the plugin's
# accounting, less the header bytes an interface counter already includes
# where this script counts: "ethernet" is 38 bytes and both counters see
# 14 of them; "pppoe" is 46 and the line's far end sees 22 (Ethernet and
# PPPoE), the client 14.
case $WAN in
ipoe)
	OVERHEAD=38
	EXTRA_UP=24
	EXTRA_DOWN=24
	LINE='"interface":"wan0","link":"ethernet"'
	;;
pppoe)
	OVERHEAD=46
	EXTRA_UP=24
	EXTRA_DOWN=32
	LINE='"wan":"rb","link":"auto"'
	pppoe_needs || exit 1
	;;
*)
	echo "QOS_WAN is ipoe or pppoe"
	exit 2
	;;
esac

rm -rf "$W" "$OUT"
mkdir -p "$W/veer/plugins" "$OUT" || exit 1
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
check() { # description actual expected
	if [ "$2" = "$3" ]; then ok "$1 ($2)"; else bad "$1: got '$2', want '$3'"; fi
}
between() { # description value low high
	if [ -n "$2" ] && [ "$2" -ge "$3" ] 2>/dev/null && [ "$2" -le "$4" ] 2>/dev/null; then
		ok "$1 ($2)"
	else
		bad "$1: got '$2', want $3..$4"
	fi
}
contains() { # description text needle
	case "$2" in
	*"$3"*) ok "$1" ;;
	*) bad "$1: '$2' does not name '$3'" ;;
	esac
}
has() { # part
	case " $PARTS " in *" $1 "*) return 0 ;; esac
	return 1
}
now_ms() { date +%s%3N; }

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
plugin_state() { # plugin true|false
	api POST "/api/plugins/$1/state" "{\"enabled\":$2}" >/dev/null
	echo "  $1 enabled=$2: HTTP $(cat "$W/code")"
}
act() { # plugin action payload: prints the HTTP status, the body in $W/body
	api POST "/api/plugins/$1/actions/$2" "{\"payload\":$3}" >/dev/null
	cat "$W/code"
}
# The members of the settings record's data; prints the HTTP status. The
# first write creates the record (201, printed as 200 like an update).
qos_set() {
	api PUT /api/plugins/qos/resources/settings/default "{\"data\":{$1},\"enabled\":true}" >/dev/null
	if [ "$(cat "$W/code")" = 404 ]; then
		api POST /api/plugins/qos/resources/settings "{\"key\":\"default\",\"data\":{$1},\"enabled\":true}" >/dev/null
		[ "$(cat "$W/code")" != 201 ] || echo 200 >"$W/code"
	fi
	cat "$W/code"
}
qos_on() { # upload kbit/s, download kbit/s
	qos_set "\"enabled\":true,\"lines\":[{$LINE,\"upload_kbps\":$1,\"download_kbps\":$2}]"
}
qos_off() { qos_set "\"enabled\":false,\"lines\":[{$LINE,\"upload_kbps\":$SET_UP,\"download_kbps\":$SET_DOWN}]"; }
qos_if() { # interface, expression over its entry in the status record
	api GET /api/plugins/qos/resources/status |
		py "[i for i in [r for r in d['records'] if r['key'] == 'default'][0]['data']['interfaces'] if i['interface'] == '$1'][0]$2"
}
# Waits until the status record says $2 for interface $1 ($3 tenths of a
# second at most, 50 by default); prints what it says in the end.
wait_if() {
	i=0
	while [ $i -lt "${3:-50}" ]; do
		s=$(qos_if "$1" "['state']")
		[ "$s" = "$2" ] && break
		i=$((i + 1))
		sleep 0.1
	done
	echo "${s:-none}"
}
kind() { tc -j qdisc show dev "$1" root | py "d[0]['kind']"; }
tcq() { # interface, expression over q, the root qdisc as tc -j prints it (-s: with statistics)
	# shellcheck disable=SC2086 # one option or none
	tc ${3:-} -j qdisc show dev "$1" root | python3 -c "import json,sys
q=json.load(sys.stdin)[0]
print($2)" 2>/dev/null
}
stat() { cat "/sys/class/net/$1/statistics/$2"; }

VEER_PID=
SRV_PIDS=
BG_PIDS=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	for p in $SRV_PIDS $BG_PIDS; do kill "$p" 2>/dev/null; done
	pppoe_server_stop
	echo "daemon log: $(wc -l <"$OUT/veer.log" 2>/dev/null) lines, panic lines: $(grep -ci panic "$OUT/veer.log" 2>/dev/null)"
	grep -i 'panic' "$OUT/veer.log" 2>/dev/null | cut -c1-240 | head -5
	echo "RESULT pass=$pass fail=$fail"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --- network ---------------------------------------------------------------
for n in cli cl2 isp srv; do
	ip netns add $n
	ip netns exec $n ip link set lo up
done
ip link add lan0 type veth peer name eth0 netns cli
ip link add lan1 type veth peer name eth0 netns cl2
ip link add wan0 type veth peer name i0 netns isp
ip netns exec isp ip link add i1 type veth peer name eth0 netns srv
ip netns exec isp ip link add ibr type bridge forward_delay 0
for dev in i0 i1; do
	ip netns exec isp ip link set $dev master ibr
	ip netns exec isp ip link set $dev up
done
ip netns exec isp ip link set ibr up
for dev in lan0 lan1 wan0; do ip link set $dev up; done
ip netns exec cli ip link set eth0 up
ip netns exec cli ip addr add 192.168.1.100/24 dev eth0
ip netns exec cli ip route add default via 192.168.1.1
ip netns exec cl2 ip link set eth0 up
ip netns exec cl2 ip addr add 192.168.1.101/24 dev eth0
ip netns exec cl2 ip route add default via 192.168.1.1
ip netns exec srv ip link set eth0 up
ip netns exec srv ip addr add 203.0.113.1/24 dev eth0
ip netns exec srv ip addr add 8.8.8.8/32 dev lo
sysctl -qw net.ipv4.ip_forward=1
if [ "$WAN" = ipoe ]; then
	ip addr add 203.0.113.2/24 dev wan0
	ip route add default via 203.0.113.1
else
	pppoe_server srv eth0 || exit 1
fi
# The line: bytes of queue = rate * 0.6 s.
ip netns exec isp tc qdisc add dev i1 root tbf rate ${LINE_UP}mbit burst 64kb limit $((LINE_UP * 75000))
ip netns exec isp tc qdisc add dev i0 root tbf rate ${LINE_DOWN}mbit burst 128kb limit $((LINE_DOWN * 75000))
for port in 5201 5202; do
	ip netns exec srv iperf3 -s -B 8.8.8.8 -p $port >"$OUT/iperf-server-$port.log" 2>&1 &
	SRV_PIDS="$SRV_PIDS $!"
done
echo "tools: $(tc -V 2>&1 | head -1); $(iperf3 --version 2>&1 | head -1); kernel $(uname -r)"
echo "line: $(ip netns exec isp tc qdisc show dev i1 root | cut -c1-90) | $(ip netns exec isp tc qdisc show dev i0 root | cut -c1-90)"

# --- daemon and plugins ------------------------------------------------------
NEED="lan_core"
[ "$WAN" = ipoe ] || NEED="pppoe_client wan_core lan_core"
# The base part alone measures the line without the plugin.
[ "$PARTS" = base ] || NEED="$NEED qos"
for p in $NEED; do
	[ -d "$PLUGINS/$p" ] || { echo "$PLUGINS/$p is not staged"; exit 1; }
	cp -R "$PLUGINS/$p" "$W/veer/plugins/"
done
cat >"$W/veer/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/veer/plugins",
  "default_engine": "auto"
}
EOF
start_daemon() {
	(cd "$W/veer" && exec "$VEER" -config "$W/veer/config.json" >>"$OUT/veer.log" 2>&1) &
	VEER_PID=$!
}
wait_api() {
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
}
start_daemon
wait_api
check "the daemon has its kernel dataplane" "$(grep -c 'kernel dataplane unavailable' "$OUT/veer.log")" 0
EGRESS=wan0
WANREF=
if [ "$WAN" = pppoe ]; then
	EGRESS=veerl0
	WANREF='"wan_ref": "rb",'
	pppoe_dial
fi
lan_apply() { # prints the HTTP status
	act lan_core apply_network "{
  \"lan_id\": \"q\", \"bridge\": \"br-lan\", \"ports\": [\"lan0\", \"lan1\"], \"addresses\": [\"192.168.1.1/24\"],
  \"mtu\": 1500, $WANREF \"wan_egress_interface\": \"$EGRESS\", \"protocol\": \"tcp+udp+icmp\", \"auto_egress_nat\": true,
  \"dhcpv4_enabled\": false
}"
}
plugin_state lan_core true
sleep 1
check "lan_core apply_network" "$(lan_apply)" 200
i=0
until ip netns exec cli ping -c1 -W1 8.8.8.8 >/dev/null 2>&1; do
	i=$((i + 1))
	[ $i -lt 30 ] || { echo "no path from the client to the server"; cut -c1-300 "$W/body"; tail -5 "$OUT/veer.log" | cut -c1-240; exit 1; }
	sleep 0.2
done
ip netns exec cl2 ping -c1 -W2 8.8.8.8 >/dev/null 2>&1 || echo "the second client has no path"
api GET /api/kernel/runtime >"$OUT/kernel-runtime.json"

# --- measuring ---------------------------------------------------------------
# RTT over the echo requests $2..$3 of a ping log: "avg p50 p95 max n", ms
# rounded to tenths and printed in tenths of a millisecond (integers).
rtt() {
	python3 - "$1" "$2" "$3" <<'EOF'
import re, sys
lo, hi = int(sys.argv[2]), int(sys.argv[3])
v = []
for line in open(sys.argv[1]):
    m = re.search(r"icmp_seq=(\d+) .*time=([0-9.]+) ms", line)
    if m and lo <= int(m.group(1)) <= hi:
        v.append(float(m.group(2)))
v.sort()
if not v:
    print("0 0 0 0 0")
else:
    p = lambda q: v[min(len(v) - 1, int(q * len(v)))]
    print(*(round(10 * x) for x in (sum(v) / len(v), p(0.5), p(0.95), v[-1])), len(v))
EOF
}
# Bytes and packets that crossed the shaped hop: what the line's far end
# received from the router (up), what the client received (down).
counters() {
	if [ "$1" = up ]; then
		ip netns exec isp sh -c 'echo "$(cat /sys/class/net/i0/statistics/rx_bytes) $(cat /sys/class/net/i0/statistics/rx_packets)"'
	else
		ip netns exec cli sh -c 'echo "$(cat /sys/class/net/eth0/statistics/rx_bytes) $(cat /sys/class/net/eth0/statistics/rx_packets)"'
	fi
}
# kbit/s between two counter samples in the plugin's accounting: every
# packet's IP length plus the link's overhead.
wire() { # up|down "bytes packets" "bytes packets" ms
	w_extra=$EXTRA_DOWN
	[ "$1" = up ] && w_extra=$EXTRA_UP
	# shellcheck disable=SC2086 # two fields each
	set -- $2 $3 $4
	echo $(((($3 - $1) + w_extra * ($4 - $2)) * 8 / $5))
}
# Loads the line from cli for $3 seconds with $4 TCP streams ($2: up or
# down) and pings through it meanwhile. The steady stretch is from 5 s to
# 3 s before the end. Sets M_RC (iperf3's exit status), M_GOOD (kbit/s
# iperf3 says the receiver got), M_WIRE (kbit/s in the plugin's accounting
# over the steady stretch) and M_AVG M_P50 M_P95 M_MAX (RTT there, in
# tenths of a millisecond).
load() {
	l_name=$1 l_dir=$2 l_secs=$3
	l_rev=
	[ "$l_dir" = down ] && l_rev=-R
	ip netns exec cli ping -i 0.2 -w "$l_secs" 8.8.8.8 >"$OUT/$l_name.ping.txt" 2>&1 &
	l_ping=$!
	# shellcheck disable=SC2086 # $l_rev is one word or none
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t "$l_secs" -P "$4" $l_rev -J >"$OUT/$l_name.iperf.json" 2>&1 &
	l_iperf=$!
	BG_PIDS="$l_ping $l_iperf"
	sleep 5
	l_c0=$(counters "$l_dir")
	l_t0=$(now_ms)
	sleep $((l_secs - 8))
	l_c1=$(counters "$l_dir")
	l_t1=$(now_ms)
	wait $l_iperf
	M_RC=$?
	wait $l_ping
	BG_PIDS=
	M_WIRE=$(wire "$l_dir" "$l_c0" "$l_c1" $((l_t1 - l_t0)))
	M_GOOD=$(py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/$l_name.iperf.json")
	# shellcheck disable=SC2046 # five fields
	set -- $(rtt "$OUT/$l_name.ping.txt" 25 $(((l_secs - 3) * 5)))
	M_AVG=$1 M_P50=$2 M_P95=$3 M_MAX=$4
	echo "  $l_name: rtt avg/p50/p95/max $(tenths "$M_AVG")/$(tenths "$M_P50")/$(tenths "$M_P95")/$(tenths "$M_MAX") ms over $5 echoes; iperf3 $M_GOOD kbit/s; in the setting's accounting $M_WIRE kbit/s"
}
tenths() { echo "$(($1 / 10)).$(($1 % 10))"; }

# The RTT of the idle line: every later number is an increase over it.
ip netns exec cli ping -i 0.2 -c 25 8.8.8.8 >"$OUT/idle.ping.txt" 2>&1
# shellcheck disable=SC2046 # five fields
set -- $(rtt "$OUT/idle.ping.txt" 1 25)
IDLE=$2
echo "idle rtt p50: $(tenths "$IDLE") ms"

if has base; then
	echo "--- base: the line without qos (qos not enabled)"
	check "wan0 has its default root" "$(kind wan0)" noqueue
	check "br-lan has its default root" "$(kind br-lan)" noqueue
	load base-up up "$SECS" "$STREAMS"
	BASE_UP=$M_GOOD
	between "upload: the loaded line answers late (p50 increase, 0.1 ms)" $((M_P50 - IDLE)) 500 30000
	load base-down down "$SECS" "$STREAMS"
	BASE_DOWN=$M_GOOD
	between "download: the loaded line answers late (p50 increase, 0.1 ms)" $((M_P50 - IDLE)) 500 30000
fi

[ "$PARTS" != base ] || exit 0
plugin_state qos true
sleep 1
[ "$(cat "$W/code")" = 200 ] || { echo "the qos plugin did not start: $(cut -c1-300 "$W/body")"; exit 1; }

if has sqm; then
	echo "--- sqm: $SET_UP / $SET_DOWN kbit/s on a $LINE_UP / $LINE_DOWN Mbit/s line ($WAN)"
	check "settings accepted" "$(qos_on $SET_UP $SET_DOWN)" 200
	check "status: wan0" "$(wait_if wan0 active)/$(qos_if wan0 "['role']")/$(qos_if wan0 "['bandwidth_kbps']")" "active/upload/$SET_UP"
	check "status: br-lan" "$(wait_if br-lan active)/$(qos_if br-lan "['role']")/$(qos_if br-lan "['bandwidth_kbps']")" "active/download/$SET_DOWN"
	for dev in wan0 br-lan; do
		m=$(qos_if $dev "['message']")
		[ -z "$m" ] || echo "  status: $dev says: $m"
	done
	echo "  $(tc qdisc show dev wan0 root)"
	echo "  $(tc qdisc show dev br-lan root)"
	check "tc: wan0 kind and rate (bytes/s)" "$(tcq wan0 "q['kind']")/$(tcq wan0 "q['options']['bandwidth']")" "cake/$((SET_UP * 125))"
	check "tc: br-lan kind and rate (bytes/s)" "$(tcq br-lan "q['kind']")/$(tcq br-lan "q['options']['bandwidth']")" "cake/$((SET_DOWN * 125))"
	t=$(tc qdisc show dev wan0 root)
	contains "tc: wan0 flows" "$t" "dual-srchost"
	contains "tc: wan0 diffserv" "$t" "diffserv3"
	contains "tc: wan0 overhead" "$t" "overhead $OVERHEAD "
	contains "tc: wan0 mpu" "$t" "mpu 84"
	contains "tc: wan0 no ack filter (the line is 5:1)" "$t" "no-ack-filter"
	t=$(tc qdisc show dev br-lan root)
	contains "tc: br-lan flows" "$t" "dual-dsthost"
	contains "tc: br-lan diffserv" "$t" "besteffort"
	contains "tc: br-lan ingress mode" "$t" " ingress"
	contains "tc: br-lan overhead" "$t" "overhead $OVERHEAD"
	check "stats action" "$(act qos stats '{}')" 200
	echo "  stats: $(cut -c1-300 "$W/body")"

	load sqm-up up "$SECS" "$STREAMS"
	check "upload: iperf3 finished" "$M_RC" 0
	between "upload: p50 RTT increase under load (0.1 ms, limit 15 ms)" $((M_P50 - IDLE)) -5 149
	between "upload: mean RTT increase under load (0.1 ms, limit 15 ms)" $((M_AVG - IDLE)) -5 149
	echo "  upload: p95 increase $(tenths $((M_P95 - IDLE))) ms, max increase $(tenths $((M_MAX - IDLE))) ms"
	between "upload: throughput in the setting's accounting (kbit/s, 95%..101% of $SET_UP)" "$M_WIRE" $((SET_UP * 95 / 100)) $((SET_UP * 101 / 100))
	[ -z "${BASE_UP:-}" ] || echo "  upload: iperf3 $M_GOOD kbit/s with qos, $BASE_UP without"

	load sqm-down down "$SECS" "$STREAMS"
	check "download: iperf3 finished" "$M_RC" 0
	between "download: p50 RTT increase under load (0.1 ms, limit 15 ms)" $((M_P50 - IDLE)) -5 149
	between "download: mean RTT increase under load (0.1 ms, limit 15 ms)" $((M_AVG - IDLE)) -5 149
	echo "  download: p95 increase $(tenths $((M_P95 - IDLE))) ms, max increase $(tenths $((M_MAX - IDLE))) ms"
	between "download: throughput in the setting's accounting (kbit/s, 95%..101% of $SET_DOWN)" "$M_WIRE" $((SET_DOWN * 95 / 100)) $((SET_DOWN * 101 / 100))
	[ -z "${BASE_DOWN:-}" ] || echo "  download: iperf3 $M_GOOD kbit/s with qos, $BASE_DOWN without"
	tc -s qdisc show dev wan0 root >"$OUT/sqm-wan0.tc.txt"
	tc -s qdisc show dev br-lan root >"$OUT/sqm-br-lan.tc.txt"
	echo "  wan0: $(grep -o 'average network hdr offset: *[0-9]*' "$OUT/sqm-wan0.tc.txt"), br-lan: $(grep -o 'average network hdr offset: *[0-9]*' "$OUT/sqm-br-lan.tc.txt")"
fi

if has fair; then
	echo "--- fair: one client with 1 stream, the other with 8, both downloading"
	check "settings" "$(qos_on $SET_UP $SET_DOWN)" 200
	wait_if br-lan active >/dev/null
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 15 -P 1 -R -J >"$OUT/fair-cli.json" 2>&1 &
	f1=$!
	ip netns exec cl2 iperf3 -c 8.8.8.8 -p 5202 -t 15 -P 8 -R -J >"$OUT/fair-cl2.json" 2>&1 &
	f2=$!
	BG_PIDS="$f1 $f2"
	wait $f1
	wait $f2
	BG_PIDS=
	a=$(py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/fair-cli.json")
	b=$(py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/fair-cl2.json")
	echo "  1 stream: ${a:-?} kbit/s, 8 streams: ${b:-?} kbit/s"
	between "the client with 1 stream gets about half (percent)" $((${a:-0} * 100 / (${a:-0} + ${b:-0} + 1))) 40 60
fi

if has up; then
	echo "--- up: one client with 1 stream, the other with 8, both uploading"
	# The share of the client with 1 stream, in percent of both.
	up_share() { # name for the logs
		ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 15 -P 1 -J >"$OUT/$1-cli.json" 2>&1 &
		f1=$!
		ip netns exec cl2 iperf3 -c 8.8.8.8 -p 5202 -t 15 -P 8 -J >"$OUT/$1-cl2.json" 2>&1 &
		f2=$!
		wait $f1
		wait $f2
		a=$(py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/$1-cli.json")
		b=$(py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/$1-cl2.json")
		echo "  1 stream: ${a:-?} kbit/s, 8 streams: ${b:-?} kbit/s" >&2
		echo $((${a:-0} * 100 / (${a:-0} + ${b:-0} + 1)))
	}
	check "settings" "$(qos_on $SET_UP 0)" 200
	wait_if wan0 active >/dev/null
	cake=$(tcq wan0 "q['handle']")
	contains "tc: the upload's cake has the classifier" "$(tc filter show dev wan0 parent "$cake")" veer_lan_sender
	check "tc: hosts by source address" "$(tcq wan0 "q['options']['flowmode']")" dual-srchost
	between "the client with 1 stream gets about half (percent)" "$(up_share up)" 40 60
	# The same cake without the classifier knows only flows.
	tc filter del dev wan0 parent "$cake" prio 1
	sleep 0.5
	between "without the classifier it gets about a ninth (percent)" "$(up_share up-flows)" 5 25
	check "daemon log: the marks went on, then off" "$(grep -c 'carry a mark for their LAN sender, for' "$OUT/veer.log")/$(grep -c 'no longer carry a mark' "$OUT/veer.log")" 1/1
	check "settings off" "$(qos_off)" 200
	check "settings" "$(qos_on $SET_UP $SET_DOWN)" 200
	wait_if wan0 active >/dev/null
	contains "tc: the classifier is back" "$(tc filter show dev wan0 parent "$(tcq wan0 "q['handle']")")" veer_lan_sender
fi

if has class; then
	echo "--- class: the upload's priority classes, and its flows"
	# $1 UDP packets with the DSCP $2, each from a port of its own, to $3
	# from namespace $4 ("" is the router). The sockets are not connected and
	# make no IPv6 flow label: the kernel gives their packets no flow hash,
	# like most packets a network card receives.
	cat >"$W/marked.py" <<'EOF'
import socket, sys
count, dscp, dst = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
v6 = ":" in dst
socks = []
for i in range(count):
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(*((socket.IPPROTO_IPV6, socket.IPV6_TCLASS) if v6 else (socket.IPPROTO_IP, socket.IP_TOS)), dscp << 2)
    if v6:
        s.setsockopt(socket.IPPROTO_IPV6, 70, 0)  # IPV6_AUTOFLOWLABEL
    s.bind(("", 41000 + i))
    socks.append(s)
for s in socks:
    s.sendto(b"x" * 400, (dst, 7000))
EOF
	marked() {
		if [ -n "$4" ]; then
			ip netns exec "$4" python3 "$W/marked.py" "$1" "$2" "$3"
		else
			python3 "$W/marked.py" "$1" "$2" "$3"
		fi
	}
	tins() { tcq wan0 "' '.join(str(t['sent_packets']) for t in q['tins'])" -s; }
	# Sends 40 marked packets and says which class most of them left in and
	# how many queues they waited in.
	class_of() { # DSCP destination namespace
		c0=$(tins)
		marked 40 "$1" "$2" "$3"
		c_queues=$(tc -s class show dev wan0 | grep -c 'backlog [1-9]')
		sleep 3
		python3 -c "import sys
a, b = ([int(x) for x in v.split()] for v in sys.argv[1:3])
d = [y - x for x, y in zip(a, b)]
print(['bulk', 'best effort', 'voice'][d.index(max(d))] if max(d) >= 40 else 'none', d, file=sys.stderr)
print(['bulk', 'best effort', 'voice'][d.index(max(d))] if max(d) >= 40 else 'none')" "$c0" "$(tins)"
		echo "  DSCP $1 to $2: $c_queues queues" >&2
		echo "$c_queues" >"$W/queues"
	}
	# Slow enough that the packets wait: 40 of them take about 1.5 s.
	check "settings" "$(qos_on 100 0)" 200
	wait_if wan0 active >/dev/null
	check "IPv4, not marked" "$(class_of 0 8.8.8.8 cli)" "best effort"
	between "IPv4: 40 flows wait in queues of their own" "$(cat "$W/queues")" 30 40
	check "IPv4, EF" "$(class_of 46 8.8.8.8 cli)" voice
	check "IPv4, CS1" "$(class_of 8 8.8.8.8 cli)" bulk
	# IPv6 from the router itself: the line's interface is the same.
	sysctl -qw "net.ipv6.conf.$EGRESS.disable_ipv6=0"
	ip -6 addr add 2001:db8:77::1/64 dev "$EGRESS" nodad
	ip -6 neigh replace 2001:db8:77::2 lladdr 02:00:00:00:77:02 dev "$EGRESS"
	check "IPv6, not marked" "$(class_of 0 2001:db8:77::2 "")" "best effort"
	between "IPv6: 40 flows wait in queues of their own" "$(cat "$W/queues")" 30 40
	check "IPv6, EF" "$(class_of 46 2001:db8:77::2 "")" voice
	check "IPv6, CS1" "$(class_of 8 2001:db8:77::2 "")" bulk
	ip -6 addr del 2001:db8:77::1/64 dev "$EGRESS"
	tc -s qdisc show dev wan0 root >"$OUT/class-wan0.tc.txt"
	echo "  wan0: $(grep -oE 'average network hdr offset: *[0-9]*|network layer size: .*' "$OUT/class-wan0.tc.txt" | tr '\n' ' ')"
	check "settings" "$(qos_on $SET_UP $SET_DOWN)" 200
fi

if has path; then
	echo "--- path: a running download moves onto the bridge's queue at once"
	check "qos off" "$(qos_off)" 200
	sleep 1
	check "br-lan has its default root" "$(kind br-lan)" noqueue
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 16 -P 2 -R -J >"$OUT/path.json" 2>&1 &
	pp=$!
	BG_PIDS=$pp
	sleep 4
	b0=$(stat br-lan tx_packets); l0=$(stat lan0 tx_packets)
	sleep 1
	b1=$(stat br-lan tx_packets); l1=$(stat lan0 tx_packets)
	echo "  before: br-lan sent $((b1 - b0)) packets in 1 s, lan0 $((l1 - l0))"
	between "before: the download goes straight to the member port (percent through br-lan)" $(((b1 - b0) * 100 / (l1 - l0 + 1))) 0 5
	check "qos on" "$(qos_on $SET_UP $SET_DOWN)" 200
	sleep 1
	b0=$(stat br-lan tx_packets); l0=$(stat lan0 tx_packets)
	sleep 1
	b1=$(stat br-lan tx_packets); l1=$(stat lan0 tx_packets)
	echo "  1 s after: br-lan sent $((b1 - b0)) packets in 1 s, lan0 $((l1 - l0))"
	between "1 s after: the download goes through br-lan (percent)" $(((b1 - b0) * 100 / (l1 - l0 + 1))) 95 105
	check "qos off again" "$(qos_off)" 200
	sleep 2
	b0=$(stat br-lan tx_packets); l0=$(stat lan0 tx_packets)
	sleep 1
	b1=$(stat br-lan tx_packets); l1=$(stat lan0 tx_packets)
	echo "  2 s after the queue is gone: br-lan sent $((b1 - b0)) packets in 1 s, lan0 $((l1 - l0)) (the running connection)"
	wait $pp
	check "the download finished" "$?" 0
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 4 -P 2 -R -J >"$OUT/path2.json" 2>&1 &
	pp=$!
	sleep 2
	b0=$(stat br-lan tx_packets); l0=$(stat lan0 tx_packets)
	sleep 1
	b1=$(stat br-lan tx_packets); l1=$(stat lan0 tx_packets)
	wait $pp
	echo "  a new download: br-lan sent $((b1 - b0)) packets in 1 s, lan0 $((l1 - l0))"
	between "a new download goes straight to the member port again (percent through br-lan)" $(((b1 - b0) * 100 / (l1 - l0 + 1))) 0 5
fi

if has rate; then
	echo "--- rate: the download rate changed under a running connection"
	check "settings" "$(qos_on $SET_UP $SET_DOWN)" 200
	wait_if br-lan active >/dev/null
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 24 -P 4 -R -J >"$OUT/rate.json" 2>&1 &
	rp=$!
	BG_PIDS=$rp
	sleep 5
	c0=$(counters down); t0=$(now_ms)
	sleep 4
	c1=$(counters down); t1=$(now_ms)
	check "settings (50000 down)" "$(qos_on $SET_UP 50000)" 200
	sleep 3
	c2=$(counters down); t2=$(now_ms)
	sleep 8
	c3=$(counters down); t3=$(now_ms)
	wait $rp
	check "the connection lived through it (iperf3 exit)" "$?" 0
	between "before: kbit/s in the setting's accounting" "$(wire down "$c0" "$c1" $((t1 - t0)))" $((SET_DOWN * 95 / 100)) $((SET_DOWN * 101 / 100))
	between "after: kbit/s in the setting's accounting (95%..101% of 50000)" "$(wire down "$c2" "$c3" $((t3 - t2)))" 47500 50500
	check "tc: br-lan rate (bytes/s)" "$(tcq br-lan "q['options']['bandwidth']")" 6250000
fi

if has state; then
	echo "--- state: what the status says and what is left behind"
	check "a line on an interface that is not there" "$(qos_set '"enabled":true,"lines":[{"interface":"nosuch0","link":"ethernet","upload_kbps":19000,"download_kbps":0}]')" 200
	check "status: waiting" "$(wait_if nosuch0 waiting)" waiting
	check "wan0 is no longer shaped" "$(kind wan0)" noqueue
	check "br-lan is not shaped (no download rate)" "$(kind br-lan)" noqueue

	tc qdisc add dev wan0 root fq_codel
	check "settings over somebody else's qdisc" "$(qos_on $SET_UP $SET_DOWN)" 200
	check "status: conflict on wan0" "$(wait_if wan0 conflict)" conflict
	contains "status: the message names the qdisc" "$(qos_if wan0 "['message']")" "fq_codel"
	check "status: br-lan is shaped all the same" "$(wait_if br-lan active)" active
	check "tc: the hand-made root stays" "$(kind wan0)" fq_codel
	# Saving the same settings again is a no-op for the host, and a qdisc
	# that goes is no link event: the plugin tries again by itself every
	# 30 s while an interface is in conflict.
	tc qdisc del dev wan0 root
	t0=$(now_ms)
	check "status: wan0 active by itself once the hand-made root is gone" "$(wait_if wan0 active 400)" active
	echo "  it took $((($(now_ms) - t0) / 1000)) s"
	check "tc: wan0 is shaped" "$(kind wan0)" cake

	# Only what differs is set again: tc monitor prints every qdisc the
	# kernel was asked to change.
	monitored() { # name, then the settings call's arguments: prints the HTTP status
		m_name=$1
		shift
		tc monitor >"$OUT/$m_name.monitor.txt" 2>&1 &
		m_pid=$!
		BG_PIDS=$m_pid
		sleep 0.3
		qos_on "$@"
		sleep 1
		kill "$m_pid" 2>/dev/null
		wait "$m_pid" 2>/dev/null
		BG_PIDS=
	}
	check "the same settings again" "$(monitored same $SET_UP $SET_DOWN)" 200
	check "tc: the same settings set no qdisc again (qdisc events)" "$(grep -c 'qdisc cake' "$OUT/same.monitor.txt")" 0
	check "another download rate" "$(monitored changed $SET_UP 50000)" 200
	check "tc: only the bridge's qdisc is set again (qdisc events, on br-lan)" "$(grep -c 'qdisc cake' "$OUT/changed.monitor.txt")/$(grep 'qdisc cake' "$OUT/changed.monitor.txt" | grep -c 'dev br-lan')" 1/1
	check "settings back" "$(qos_on $SET_UP $SET_DOWN)" 200
	sleep 0.5

	echo "  refused settings:"
	check "an unknown field (the schema)" "$(qos_set '"enabled":true,"lines":[],"bogus":1')" 400
	check "a rate out of range (the schema)" "$(qos_set '"enabled":true,"lines":[{"interface":"wan0","upload_kbps":50,"download_kbps":0}]')" 400
	api GET /api/plugins/qos/resources/settings >"$OUT/settings-after-400.json"
	check "the refused record was not stored (lines, upload)" "$(py "[len(r['data']['lines']) for r in d['records']][0], [r['data']['lines'][0]['upload_kbps'] for r in d['records']][0]" <"$OUT/settings-after-400.json")" "1 $SET_UP"
	# What the schema cannot say the plugin refuses when the host applies
	# the record: the host has stored it by then and answers 500.
	check "shares over 100 (the plugin)" "$(qos_set '"enabled":true,"lines":[],"lan_shares":{"q":80,"x":30}')" 500
	contains "the answer says why" "$(grep -o 'lan_shares add up to [^"]*' "$W/body" | head -1)" "more than 100%"
	check "tc: untouched by the refused writes" "$(kind wan0)/$(kind br-lan)" cake/cake
	check "tc: rates untouched (bytes/s)" "$(tcq wan0 "q['options']['bandwidth']")/$(tcq br-lan "q['options']['bandwidth']")" "$((SET_UP * 125))/$((SET_DOWN * 125))"
	check "status: untouched" "$(qos_if wan0 "['state']")/$(qos_if br-lan "['state']")" active/active
	check "settings that can be used again" "$(qos_on $SET_UP $SET_DOWN)" 200

	kill -9 "$VEER_PID" 2>/dev/null
	wait "$VEER_PID" 2>/dev/null
	pkill -9 -f "$W/veer" 2>/dev/null
	sleep 0.5
	check "tc: the queues outlive the daemon" "$(kind wan0)/$(kind br-lan)" cake/cake
	start_daemon
	wait_api
	sleep 3
	check "after the start: still shaped" "$(kind wan0)/$(kind br-lan)" cake/cake
	check "after the start: status" "$(wait_if wan0 active)/$(wait_if br-lan active)" active/active
	check "after the start: rates (bytes/s)" "$(tcq wan0 "q['options']['bandwidth']")/$(tcq br-lan "q['options']['bandwidth']")" "$((SET_UP * 125))/$((SET_DOWN * 125))"

	# The bridge is LAN Core's: it goes with LAN Core and comes back as a
	# new link.
	echo "  the bridge goes away and comes back:"
	old=$(cat /sys/class/net/br-lan/ifindex)
	plugin_state lan_core false
	i=0
	while [ -e /sys/class/net/br-lan ] && [ $i -lt 30 ]; do sleep 0.1; i=$((i + 1)); done
	check "the bridge went with LAN Core" "$([ -e /sys/class/net/br-lan ] && echo there || echo gone)" gone
	sleep 1
	check "status: no download entry is left" "$(qos_if br-lan "['state']")" ""
	check "tc and status: the upload stays shaped" "$(kind wan0)/$(qos_if wan0 "['state']")" cake/active
	plugin_state lan_core true
	sleep 1
	check "lan_core apply_network" "$(lan_apply)" 200
	check "status: the new bridge is shaped" "$(wait_if br-lan active)" active
	check "tc: the new bridge's kind and rate (bytes/s)" "$(kind br-lan)/$(tcq br-lan "q['options']['bandwidth']")" "cake/$((SET_DOWN * 125))"
	echo "  br-lan: ifindex $old before, $(cat /sys/class/net/br-lan/ifindex 2>/dev/null) now"
	i=0
	until ip netns exec cli ping -c1 -W1 8.8.8.8 >/dev/null 2>&1 || [ $i -ge 30 ]; do i=$((i + 1)); sleep 0.2; done
	check "the client reaches the server again (tries)" "$([ $i -lt 30 ] && echo yes || echo no)" yes

	check "enabled: false" "$(qos_off)" 200
	sleep 1
	check "tc: the default roots are back" "$(kind wan0)/$(kind br-lan)" noqueue/noqueue
	check "settings" "$(qos_on $SET_UP $SET_DOWN)" 200
	wait_if br-lan active >/dev/null
	plugin_state qos false
	sleep 1
	check "tc: the plugin switched off leaves the default roots" "$(kind wan0)/$(kind br-lan)" noqueue/noqueue
	plugin_state qos true
	sleep 1
fi

if has idle; then
	echo "--- idle: what the plugin costs when nothing changes"
	total() { sed -n 's/.*TOTAL.*wakeups\/s *\([0-9.]*\).*/\1/p' "$1"; }
	plugin_state qos false
	sleep 10
	python3 "$D/wakeups_tree.py" 45 idle-no-qos >"$OUT/idle-no-qos.txt" 2>&1
	plugin_state qos true
	check "settings (off)" "$(qos_off)" 200
	sleep 10
	python3 "$D/wakeups_tree.py" 45 idle-qos-off >"$OUT/idle-qos-off.txt" 2>&1
	check "settings (on)" "$(qos_on $SET_UP $SET_DOWN)" 200
	wait_if br-lan active >/dev/null
	sleep 10
	python3 "$D/wakeups_tree.py" 45 idle-qos-on >"$OUT/idle-qos-on.txt" 2>&1
	n=$(total "$OUT/idle-no-qos.txt"); o=$(total "$OUT/idle-qos-off.txt"); s=$(total "$OUT/idle-qos-on.txt")
	echo "  wakeups/s: qos not enabled $n, enabled with shaping off $o, shaping $s"
	grep -h TOTAL "$OUT/idle-no-qos.txt" "$OUT/idle-qos-off.txt" "$OUT/idle-qos-on.txt" | cut -c1-120
	# The totals move with what else happens in a window (one neighbour
	# event makes LAN Core run): what the plugin itself costs is its own
	# thread in the daemon, which the tool lists once it woke up at all.
	check "shaping off: the plugin's thread never woke up" "$(grep -c 'plugin-vm-qos.*wakeups/s' "$OUT/idle-qos-off.txt")" 0
	check "shaping: the plugin's thread never woke up" "$(grep -c 'plugin-vm-qos.*wakeups/s' "$OUT/idle-qos-on.txt")" 0
	# (A PPPoE session costs wakeups of its own, with or without qos.)
	between "shaping: the daemon and its workers wake up no more than without the plugin (hundredths per second)" "$(python3 -c "print(round(100 * ($s - $n)))" 2>/dev/null)" -1000 50
fi
