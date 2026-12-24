#!/bin/sh
# IPv6 of the device table with a real daemon (docs/DEVICES.md 2.8): the
# kernel routes c0's IPv6 to srv, and the table counts it both ways, cuts it
# off and limits it; IPv6 within the LAN, to the router and to a network
# behind another router of the LAN does not count, that one also when its
# route comes later, while the network of an uplink does once a default route
# makes it one; everything goes on over a hot restart, comes back when the
# bridge's qdisc is cleared and is gone from the interfaces once the table is
# off. Runs as root inside netns_wrap.sh.
# run.sh starts it ("run.sh ipv6").
#
#   c0 02:..:03:0a 2001:db8:1::10 -- lan0 \  [br-lan 2001:db8:1::1]  wan0 -- srv 2001:db8:f::1
#   c1 02:..:03:0b 2001:db8:1::11 -- lan1 /  (c1 routes 2001:db8:2::/64)
#
# usage: ipv6.sh
# environment: RT_VEER (the daemon), RT_PLUGINS (a directory with
# lan_core/), RT_OUT. Every check prints PASS or FAIL; the last line is
# "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${RT_VEER:-$D/veer}
PLUGINS=${RT_PLUGINS:-$D/plugins}
OUT=${RT_OUT:-$D/out-ipv6}
W=${TMPDIR:-/dev/shm}/devipv6
PORT=18184
URL=http://127.0.0.1:$PORT
TOKEN=ipv6-box-token-0123456789abcdef
SRV=2001:db8:f::1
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
# The counters of a device: up bytes, up packets, down bytes, down packets,
# dropped both ways.
counters() {
	api GET /api/devices | py "[' '.join(str(x.get(k, 0)) for k in ('upload_bytes','upload_packets','download_bytes','download_packets','upload_dropped','download_dropped')) for x in d['devices'] if x['mac'] == '$1'][0]"
}
moved() { # before after: the difference, field by field
	echo "$1 $2" | awk '{for (i = 1; i <= 6; i++) printf "%d%s", $(i + 6) - $i, i < 6 ? " " : "\n"}'
}
filters() { # the device programs on br-lan, both hooks
	for hook in ingress egress; do tc filter show dev br-lan $hook 2>/dev/null; done | grep -c 'device_.*gress_v6'
}

VEER_PID=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	[ -f "$W/iperf.pid" ] && kill "$(cat "$W/iperf.pid")" 2>/dev/null
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	echo "panic lines in the daemon log: $(grep -ci panic "$OUT/veer.log" 2>/dev/null)"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --- network -------------------------------------------------------------------
for n in c0 c1 srv; do
	ip netns add $n
	ip netns exec $n ip link set lo up
done
addr6() { # ns address/len dev
	ip -n "$1" -6 addr add "$2" dev "$3" nodad
}
for spec in "lan0 c0 $M0 192.168.1.10 2001:db8:1::10" "lan1 c1 $M1 192.168.1.11 2001:db8:1::11"; do
	# shellcheck disable=SC2086 # five words
	set -- $spec
	ip link add "$1" type veth peer name eth0 netns "$2"
	ip link set "$1" up
	ip -n "$2" link set eth0 address "$3"
	ip netns exec "$2" sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.eth0.accept_ra=0
	ip -n "$2" link set eth0 up
	ip -n "$2" addr add "$4/24" dev eth0
	ip -n "$2" route add default via 192.168.1.1
	addr6 "$2" "$5/64" eth0
done
ip link add wan0 type veth peer name eth0 netns srv
ip link set wan0 up
ip -n srv link set eth0 up
ip -n srv addr add 203.0.113.1/24 dev eth0
addr6 srv $SRV/64 eth0
ip addr add 203.0.113.2/24 dev wan0
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.wan0.disable_ipv6=0 net.ipv6.conf.all.forwarding=1
ip -6 addr add 2001:db8:f::2/64 dev wan0 nodad
ip -n srv -6 route add 2001:db8:1::/64 via 2001:db8:f::2
ip -n srv -6 route add 2001:db8:2::/64 via 2001:db8:f::2
# A network behind c1, which is another router of the LAN.
ip netns exec c1 sysctl -qw net.ipv6.conf.all.forwarding=1
addr6 c1 2001:db8:2::1/64 lo
echo "tools: kernel $(uname -r); $(python3 --version 2>&1); $(iperf3 --version | head -1); CPUs $(nproc)"

# --- daemon ------------------------------------------------------------------------
cp -R "$PLUGINS/lan_core" "$W/d/plugins/"
config() { # device_table
	cat >"$W/d/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "api_key": "$TOKEN",
  "web_tls": false,
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/d/plugins",
  "default_engine": "auto",
  "device_table": $1
}
EOF
}
start() {
	(cd "$W/d" && VEER_HOT_RESTART_MARKER="$W/d/.hot-restart-kernel" exec "$VEER" -config "$W/d/config.json" >>"$OUT/veer.log" 2>&1) &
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
}
wait_for() { # what want command...: up to 20 s
	what=$1
	want=$2
	shift 2
	i=0
	until [ "$("$@")" = "$want" ]; do
		i=$((i + 1))
		[ $i -lt 100 ] || break
		sleep 0.2
	done
	check "$what" "$("$@")" "$want"
}
in_table() {
	api GET /api/devices | py "' '.join(sorted(x['mac'] for x in d['devices'] if 'table' in x.get('sources', [])))"
}
config true
start
api POST /api/plugins/lan_core/state '{"enabled":true}' >/dev/null
sleep 1
api POST /api/plugins/lan_core/actions/apply_network '{"payload":{
  "lan_id": "ipv6", "bridge": "br-lan", "ports": ["lan0", "lan1"],
  "addresses": ["192.168.1.1/24"], "mtu": 1500, "wan_egress_interface": "wan0",
  "protocol": "tcp+udp+icmp", "auto_egress_nat": true, "dhcpv4_enabled": false
}}' >/dev/null
check "lan_core apply_network" "$(cat "$W/code")" 200
ip -6 addr add 2001:db8:1::1/64 dev br-lan nodad
for n in c0 c1; do
	ip -n $n -6 route add default via 2001:db8:1::1
	ip netns exec $n ping -q -c 1 -W 2 192.168.1.1 >/dev/null
	ip netns exec $n ping -6 -q -c 1 -W 2 2001:db8:1::1 >/dev/null
done
wait_for "both clients are in the table" "$M0 $M1" in_table
wait_for "the IPv6 programs are on the LAN bridge" 2 filters

# --- counters ----------------------------------------------------------------------
# An echo of 1000 bytes is 1048 bytes of IPv6. Neighbour discovery is
# link-local or for the router and does not count.
echoes() { # ns address count size: how many came back
	ip netns exec "$1" ping -6 -q -i 0.01 -c "$3" -s "$4" -W 1 "$2" 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p'
}
b=$(counters $M0)
check "c0 reaches srv over IPv6" "$(echoes c0 $SRV 100 1000)" 100
a=$(counters $M0)
check "c0: 100 echoes there and back (up bytes, packets, down bytes, packets, drops)" "$(moved "$b" "$a")" "104800 100 104800 100 0 0"
b=$a
bo=$(counters $M1)
check "c0 reaches c1" "$(echoes c0 2001:db8:1::11 50 1000)" 50
check "c0 reaches the router" "$(echoes c0 2001:db8:1::1 50 1000)" 50
check "c0 reaches the router's address on the WAN side" "$(echoes c0 2001:db8:f::2 50 1000)" 50
check "...none of which counts for c0" "$(moved "$b" "$(counters $M0)")" "0 0 0 0 0 0"
check "...nor for c1" "$(moved "$bo" "$(counters $M1)")" "0 0 0 0 0 0"
# The network behind c1, first without a route (it goes nowhere), then with one.
ip -6 route add 2001:db8:2::/64 via 2001:db8:1::11 dev br-lan
sleep 1.5
b=$(counters $M0)
ip netns exec c0 sysctl -qw net.ipv6.conf.eth0.accept_redirects=0
check "c0 reaches the network behind c1" "$(echoes c0 2001:db8:2::1 50 1000)" 50
check "...which is no Internet traffic" "$(moved "$b" "$(counters $M0)")" "0 0 0 0 0 0"

# A second way to srv, IPv6 only. This host is on its network, which is a
# local one until a default route leaves by it.
ip link add wan6 type veth peer name eth1 netns srv
sysctl -qw net.ipv6.conf.wan6.disable_ipv6=0
ip link set wan6 up
ip -n srv link set eth1 up
ip -6 addr add 2001:db8:e::2/64 dev wan6 nodad
addr6 srv 2001:db8:e::1/64 eth1
sleep 3
b=$(counters $M0)
check "c0 reaches a network of the router" "$(echoes c0 2001:db8:e::1 50 1000)" 50
check "...which is local" "$(moved "$b" "$(counters $M0)")" "0 0 0 0 0 0"
ip -6 route add default via 2001:db8:e::1 dev wan6
sleep 1.5
b=$(counters $M0)
check "c0 reaches it once it is an uplink's" "$(echoes c0 2001:db8:e::1 50 1000)" 50
check "...which counts" "$(moved "$b" "$(counters $M0)")" "52400 50 52400 50 0 0"

# --- block -------------------------------------------------------------------------
b=$(counters $M0)
api PUT "/api/devices/$M0/policy" '{"blocked":true}' >/dev/null
check "block: HTTP" "$(cat "$W/code")" 200
check "blocked: no echo comes back from srv" "$(echoes c0 $SRV 20 1000)" 0
check "blocked: the other device goes on" "$(echoes c1 $SRV 20 1000)" 20
check "blocked: c0 still reaches the router" "$(echoes c0 2001:db8:1::1 20 1000)" 20
check "blocked: 20 dropped uploads" "$(moved "$b" "$(counters $M0)")" "0 0 0 0 20 0"

# --- qdisc cleared -------------------------------------------------------------------
# The filters go with it. The daemon looks every 15 seconds.
tc qdisc del dev br-lan clsact
check "the qdisc of the bridge is cleared: no programs" "$(filters)" 0
wait_for "...and they come back" 2 filters
check "...with the block" "$(echoes c0 $SRV 10 1000)" 0

# --- hot restart --------------------------------------------------------------------
b=$(counters $M0)
: >"$W/d/.hot-restart-kernel"
kill "$VEER_PID"
wait "$VEER_PID" 2>/dev/null
check "hot restart: the programs stay on the bridge" "$(filters)" 2
check "hot restart: c0 stays blocked without the daemon" "$(echoes c0 $SRV 10 1000)" 0
start
rm -f "$W/d/.hot-restart-kernel"
wait_for "hot restart: both clients are in the table" "$M0 $M1" in_table
sleep 3
check "hot restart: the programs are there once" "$(filters)" 2
check "hot restart: c0 stays blocked" "$(echoes c0 $SRV 10 1000)" 0
# The 10 without a daemon are in nobody's count (docs/DEVICES.md 3.3).
check "hot restart: the counters went on" "$(moved "$b" "$(counters $M0)")" "0 0 0 0 10 0"
api PUT "/api/devices/$M0/policy" '{"blocked":false}' >/dev/null
check "unblocked: every echo comes back" "$(echoes c0 $SRV 20 1000)" 20

# --- limit -------------------------------------------------------------------------
# 10 Mbit/s each way; iperf3 skips the first 2 s (the burst allowance,
# docs/DEVICES.md 5.3). Receiver goodput.
ip netns exec srv iperf3 -s -p 5201 -D -I "$W/iperf.pid" >/dev/null 2>&1
sleep 0.5
rate() { # seconds [-R]: receiver kbit/s
	t=$1
	shift
	ip netns exec c0 iperf3 -6 -c $SRV -p 5201 -t "$t" -O 2 "$@" -J >"$OUT/limit$*.json" 2>&1
	py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/limit$*.json"
}
b=$(counters $M0)
free=$(rate 3)
check "without a limit c0 uploads above 50 Mbit/s" "$(awk -v k="$free" 'BEGIN {print (k > 50000) ? "yes" : "no (" k " kbit/s)"}')" yes
echo "unlimited upload $free kbit/s; $(moved "$b" "$(counters $M0)")"
api PUT "/api/devices/$M0/policy" '{"upload_kbps":10000,"download_kbps":10000}' >/dev/null
check "limit: HTTP" "$(cat "$W/code")" 200
between "upload at a 10 Mbit/s limit, kbit/s" "$(rate 8)" 9000 10500
between "download at a 10 Mbit/s limit, kbit/s" "$(rate 8 -R)" 9000 10500

# --- off ---------------------------------------------------------------------------
kill "$VEER_PID"
wait "$VEER_PID" 2>/dev/null
check "a stop takes the programs away" "$(filters)" 0
config false
start
sleep 3
check "with the table off they are not attached" "$(filters)" 0
check "with the table off IPv6 passes" "$(echoes c0 $SRV 20 1000)" 20
grep -i "IPv6 is" "$OUT/veer.log" | cut -c1-240 | tail -5

echo "RESULT pass=$pass fail=$fail"
[ "$fail" = 0 ]
