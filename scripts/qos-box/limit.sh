#!/bin/sh
# Acceptance of the terminal table on the test box (docs/DEVICES.md, 2c):
# per-device counters, rate limits and blocking in the TC dataplane. Runs
# as root inside netns_wrap.sh (a private network and mount namespace), so
# nothing here touches the host's network. run.sh starts it ("run.sh
# limit") and lists what has to be staged.
#
#   A  cli 192.168.1.100 -- lan0 \
#                                [br-lan 192.168.1.1]  wan0 ------- eth0  srv
#   B  cl2 192.168.1.101 -- lan1 /                203.0.113.2     203.0.113.1, 8.8.8.8
#
# The router is this namespace: a real daemon with "device_table": true and
# lan_core (bridge and egress NAT, br-lan its parent interface). The WAN is
# a plain veth, so the device limit is the only bottleneck. QOS_WAN=pppoe
# dials a PPPoE session over it instead (pppoe.sh; also staged: wan_core/
# and pppoe_client/): with it "pace" checks that a session's uploads wait in
# the fq of the physical port.
#
# usage: limit.sh
# environment: QOS_VEER (the daemon), QOS_PLUGINS (a directory with
# lan_core/: plugin.json, ui/ and lib/<triple>/), QOS_OUT (where logs are
# kept), QOS_PARTS (list counters down up info block drops delete restart
# pace paceplugin off; default all, about 8 minutes), QOS_LIMIT_SECS (15): how
# long each limited transfer runs. pace and paceplugin need Linux 5.18 and
# sch_fq, paceplugin also the qos plugin (qos/) and sch_cake.
# Every check prints PASS or FAIL, informational lines INFO; the last line
# is "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
. "$D/pppoe.sh"
WAN=${QOS_WAN:-ipoe}
VEER=${QOS_VEER:-$D/veer}
PLUGINS=${QOS_PLUGINS:-$D/plugins}
OUT=${QOS_OUT:-$D/out-limit}
PARTS=${QOS_PARTS:-list counters down up info block drops delete restart pace paceplugin off}
SECS=${QOS_LIMIT_SECS:-15}
W=${TMPDIR:-/dev/shm}/qoslimit
PORT=18156
URL=http://127.0.0.1:$PORT
TOKEN=qos-limit-token-0123456789abcdef
ADMIN=qos-limit-admin-0123456789abcdef
A_IP=192.168.1.100
B_IP=192.168.1.101
# What B sends next to A in the limit parts (kbit/s, iperf3 -b): fixed, so
# "B is not affected" compares like with like.
B_RATE=100000

rm -rf "$W" "$OUT"
mkdir -p "$W/veer/plugins" "$OUT" || exit 1
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $*"; }
bad() { fail=$((fail + 1)); echo "FAIL $*"; }
info() { echo "INFO $*"; }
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
has() { # part
	case " $PARTS " in *" $1 "*) return 0 ;; esac
	return 1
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
plugin_state() { # plugin true|false
	api POST "/api/plugins/$1/state" "{\"enabled\":$2}" >/dev/null
	echo "  $1 enabled=$2: HTTP $(cat "$W/code")"
}
act() { # plugin action payload: prints the HTTP status, the body in $W/body
	api POST "/api/plugins/$1/actions/$2" "{\"payload\":$3}" >/dev/null
	cat "$W/code"
}
# A field of one device in GET /api/devices ("none" when it is not listed).
dev() { # mac field
	api GET /api/devices | py "([x for x in d['devices'] if x['mac'] == '$1'] or [{'$2': 'none'}])[0]['$2']"
}
policy() { # device json: prints the HTTP status
	api PUT "/api/devices/$1/policy" "$2" >/dev/null
	cat "$W/code"
}
unpolicy() { # device: prints the HTTP status
	api DELETE "/api/devices/$1/policy" >/dev/null
	cat "$W/code"
}
# The device's index as the store keeps it (policy changes write the row).
stored_index() { # mac
	python3 - "$W/veer/forward.db" "$1" <<'EOF' 2>/dev/null
import sqlite3, sys
db = sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
row = db.execute("SELECT device_index FROM devices WHERE mac = ?", (sys.argv[2],)).fetchone()
print(row[0] if row else "none")
EOF
}
now_ms() { date +%s%3N; }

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
	grep -i 'device table' "$OUT/veer.log" 2>/dev/null | cut -c1-240 | tail -5
	echo "RESULT pass=$pass fail=$fail"
}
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
for dev in lan0 lan1 wan0; do ip link set $dev up; done
ip netns exec cli ip link set eth0 up
ip netns exec cli ip addr add $A_IP/24 dev eth0
ip netns exec cli ip route add default via 192.168.1.1
ip netns exec cl2 ip link set eth0 up
ip netns exec cl2 ip addr add $B_IP/24 dev eth0
ip netns exec cl2 ip route add default via 192.168.1.1
ip netns exec srv ip link set eth0 up
ip netns exec srv ip addr add 203.0.113.1/24 dev eth0
ip netns exec srv ip addr add 8.8.8.8/32 dev lo
EGRESS=wan0
WANREF=
NEED=lan_core
if [ "$WAN" = pppoe ]; then
	pppoe_needs || exit 1
	EGRESS=veerl0
	WANREF='"wan_ref": "rb",'
	NEED="lan_core wan_core pppoe_client"
	pppoe_server srv eth0 || exit 1
else
	ip addr add 203.0.113.2/24 dev wan0
	ip route add default via 203.0.113.1
fi
sysctl -qw net.ipv4.ip_forward=1
# Per-packet interface counters to compare the device counters with (the
# counters part also turns segmentation offload off at the senders).
for n in cli srv; do ip netns exec $n ethtool -K eth0 gro off >/dev/null 2>&1; done
offload() { # on|off: TSO and GSO of the client's and the server's interface
	for n in cli srv; do ip netns exec $n ethtool -K eth0 tso "$1" gso "$1" >/dev/null 2>&1; done
}
A_MAC=$(ip netns exec cli cat /sys/class/net/eth0/address)
B_MAC=$(ip netns exec cl2 cat /sys/class/net/eth0/address)
for port in 5201 5202; do
	ip netns exec srv iperf3 -s -B 8.8.8.8 -p $port >"$OUT/iperf-server-$port.log" 2>&1 &
	SRV_PIDS="$SRV_PIDS $!"
done
echo "tools: $(iperf3 --version 2>&1 | head -1); kernel $(uname -r); A $A_MAC, B $B_MAC"

# --- daemon and plugins ------------------------------------------------------
for p in $NEED; do
	[ -d "$PLUGINS/$p" ] || { echo "$PLUGINS/$p is not staged"; exit 1; }
	cp -R "$PLUGINS/$p" "$W/veer/plugins/"
done
write_config() { # device_table true|false
	cat >"$W/veer/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/veer/plugins",
  "default_engine": "auto",
  "device_table": $1
}
EOF
}
start_daemon() {
	(cd "$W/veer" && exec "$VEER" -config "$W/veer/config.json" >>"$OUT/veer.log" 2>&1) &
	VEER_PID=$!
}
stop_daemon() { # a graceful stop: the device table is saved
	kill "$VEER_PID" 2>/dev/null
	wait "$VEER_PID" 2>/dev/null
	VEER_PID=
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
lan_apply() { # prints the HTTP status
	act lan_core apply_network "{
  \"lan_id\": \"q\", \"bridge\": \"br-lan\", \"ports\": [\"lan0\", \"lan1\"], \"addresses\": [\"192.168.1.1/24\"],
  \"mtu\": 1500, $WANREF \"wan_egress_interface\": \"$EGRESS\", \"protocol\": \"tcp+udp+icmp\", \"auto_egress_nat\": true,
  \"dhcpv4_enabled\": false
}"
}
# Waits until the clients reach the server (after a start the plugin
# restores the network by itself); applies the network once if not. $1: the
# clients' namespaces, both by default.
path_up() { # namespaces
	for wp_ns in $1; do
		ip netns exec "$wp_ns" ping -c1 -W1 8.8.8.8 >/dev/null 2>&1 || return 1
	done
}
wait_path() {
	i=0
	until path_up "${1:-cli cl2}"; do
		i=$((i + 1))
		[ $i -ne 25 ] || echo "  lan_core apply_network again: $(lan_apply)"
		[ $i -lt 60 ] || { echo "no path from the clients to the server"; cut -c1-300 "$W/body"; tail -5 "$OUT/veer.log" | cut -c1-240; exit 1; }
		sleep 0.2
	done
}
write_config true
start_daemon
wait_api
check "the daemon has its kernel dataplane" "$(grep -c 'kernel dataplane unavailable' "$OUT/veer.log")" 0
[ "$WAN" = ipoe ] || pppoe_dial
plugin_state lan_core true
sleep 1
check "lan_core apply_network" "$(lan_apply)" 200
wait_path
api GET /api/kernel/runtime >"$OUT/kernel-runtime.json"
check "runtime view: device_table" "$(py "d.get('device_table')" <"$OUT/kernel-runtime.json")" True

# --- measuring ---------------------------------------------------------------
# iperf3 from a client: kbit/s the receiver got. $1 client namespace, $2
# port, $3 up|down, $4 seconds, $5 more iperf3 arguments, $6 log name.
transfer() {
	t_rev=
	[ "$3" = down ] && t_rev=-R
	# shellcheck disable=SC2086 # $t_rev and $5 are words or none
	ip netns exec "$1" iperf3 -c 8.8.8.8 -p "$2" -t "$4" $t_rev $5 -J >"$OUT/$6.iperf.json" 2>&1
	py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/$6.iperf.json"
}
# A limited transfer from A next to B's fixed-rate one, both directions the
# same. Sets L_A and L_B (kbit/s).
limited_pair() { # up|down name
	ip netns exec cl2 iperf3 -c 8.8.8.8 -p 5202 -t "$SECS" $([ "$1" = down ] && echo -R) -b ${B_RATE}k -J >"$OUT/$2-b.iperf.json" 2>&1 &
	lp_b=$!
	BG_PIDS=$lp_b
	L_A=$(transfer cli 5201 "$1" "$SECS" "-P 4" "$2-a")
	wait $lp_b
	BG_PIDS=
	L_B=$(py "round(d['end']['sum_received']['bits_per_second'] / 1000)" <"$OUT/$2-b.iperf.json")
	echo "  $2: A $L_A kbit/s, B $L_B kbit/s"
}
# IPv4 bytes and packets an interface received (its byte counter less the
# Ethernet header of each packet).
ip_counters() { # namespace
	ip netns exec "$1" sh -c 'b=$(cat /sys/class/net/eth0/statistics/rx_bytes); p=$(cat /sys/class/net/eth0/statistics/rx_packets); echo "$((b - 14 * p)) $p"'
}
# Replies in a ping -D log from $3 to $4 ms after the moment $2 (epoch ms).
replies() { # log t0_ms from_ms to_ms
	python3 - "$1" "$2" "$3" "$4" <<'EOF'
import re, sys
log, t0, lo, hi = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
n = 0
for line in open(log):
    m = re.match(r"\[(\d+\.\d+)\] .*icmp_seq=", line)
    if m:
        t = float(m.group(1)) * 1000 - t0
        if lo <= t <= hi:
            n += 1
print(n)
EOF
}

if has list; then
	echo "--- list: both clients are devices"
	ip netns exec cli ping -c2 -i 0.2 8.8.8.8 >/dev/null 2>&1
	ip netns exec cl2 ping -c2 -i 0.2 8.8.8.8 >/dev/null 2>&1
	i=0
	until [ "$(dev "$A_MAC" interface)" = br-lan ] && [ "$(dev "$B_MAC" interface)" = br-lan ]; do
		i=$((i + 1))
		[ $i -lt 30 ] || break
		sleep 0.1
	done
	check "GET /api/devices: enabled and capacity" "$(api GET /api/devices | py "'%s/%s' % (d['enabled'], d['capacity'])")" True/4095
	check "A is listed on br-lan" "$(dev "$A_MAC" interface)" br-lan
	check "B is listed on br-lan" "$(dev "$B_MAC" interface)" br-lan
	check "A's addresses name its IPv4 address" "$(api GET /api/devices | py "'$A_IP' in [x for x in d['devices'] if x['mac'] == '$A_MAC'][0]['addresses']")" True
fi

if has counters; then
	echo "--- counters: the device counts what crossed the router"
	# Offload off first: every packet the sender makes is one packet on the
	# wire, so the receiver's interface counters say what crossed the router.
	# Then on: the router gets GSO packets and has to count their segments;
	# the payload iperf3 received is the yardstick then, against the first run.
	for tso in off on; do
		offload $tso
		for dir in down up; do
			ns=cli
			[ $dir = up ] && ns=srv
			c0=$(ip_counters $ns)
			d0=$(dev "$A_MAC" ${dir}load_bytes)
			p0=$(dev "$A_MAC" ${dir}load_packets)
			g=$(transfer cli 5201 $dir 8 "-P 2" counters-$dir-$tso)
			sleep 1
			c1=$(ip_counters $ns)
			d1=$(dev "$A_MAC" ${dir}load_bytes)
			p1=$(dev "$A_MAC" ${dir}load_packets)
			payload=$(py "d['end']['sum_received']['bytes']" <"$OUT/counters-$dir-$tso.iperf.json")
			# shellcheck disable=SC2086 # two fields each
			set -- $c0 $c1
			ib=$(($3 - $1))
			ip=$(($4 - $2))
			db=$((d1 - d0))
			dp=$((p1 - p0))
			per_payload=$((db * 10000 / (payload > 0 ? payload : 1)))
			echo "  $dir, offload $tso: device $db bytes / $dp packets; interface $ib IPv4 bytes / $ip packets; iperf3 $payload payload bytes, $g kbit/s"
			if [ $tso = off ]; then
				between "$dir: device bytes vs the interface's IPv4 bytes (per mille)" $((db * 1000 / (ib > 0 ? ib : 1))) 990 1010
				between "$dir: device packets vs the interface's packets (per mille)" $((dp * 1000 / (ip > 0 ? ip : 1))) 990 1010
				eval "per_payload_$dir=$per_payload"
			else
				eval "ref=\$per_payload_$dir"
				between "$dir, offload on: bytes per device packet (GSO segments are counted)" $((db / (dp > 0 ? dp : 1))) 1300 1500
				between "$dir, offload on: device bytes per payload byte vs offload off (per 10000, $ref then)" "$per_payload" $((ref * 98 / 100)) $((ref * 102 / 100))
			fi
			info "$dir, offload $tso: device bytes per iperf3 payload byte (per 10000): $per_payload"
		done
	done
fi

if has down; then
	echo "--- down: 10000 kbit/s download limit on A (by IPv4 address)"
	B_BASE=$(transfer cl2 5202 down "$SECS" "-b ${B_RATE}k" base-b-down)
	echo "  B baseline $B_BASE kbit/s"
	check "PUT download_kbps 10000 by IPv4" "$(policy $A_IP '{"download_kbps":10000}')" 200
	check "the policy names A" "$(py "'%s/%s' % (d['mac'], d['download_kbps'])" <"$W/body")" "$A_MAC/10000"
	drop0=$(dev "$A_MAC" download_dropped)
	limited_pair down limit-down
	between "A downloads at 9.0..10.5 Mbit/s (kbit/s)" "$L_A" 9000 10500
	between "B is not affected (kbit/s, within 15% of $B_BASE)" "$L_B" $((B_BASE * 85 / 100)) $((B_BASE * 115 / 100))
	drop1=$(dev "$A_MAC" download_dropped)
	between "A's download_dropped moved" $((drop1 - drop0)) 1 1000000000
fi

if has up; then
	echo "--- up: 10000 kbit/s upload limit on A"
	B_BASE=$(transfer cl2 5202 up "$SECS" "-b ${B_RATE}k" base-b-up)
	echo "  B baseline $B_BASE kbit/s"
	check "PUT upload_kbps 10000 (download limit off)" "$(policy $A_IP '{"upload_kbps":10000}')" 200
	limited_pair up limit-up
	between "A uploads at 9.0..10.5 Mbit/s (kbit/s)" "$L_A" 9000 10500
	between "B is not affected (kbit/s, within 15% of $B_BASE)" "$L_B" $((B_BASE * 85 / 100)) $((B_BASE * 115 / 100))
	g=$(transfer cli 5201 down 5 "-P 4" up-leaves-down)
	between "the download is not limited meanwhile (kbit/s)" "$g" 20000 100000000
fi

if has info; then
	echo "--- info: other download limits"
	for kbps in 1000 100000; do
		policy "$A_MAC" "{\"download_kbps\":$kbps}" >/dev/null
		g=$(transfer cli 5201 down "$SECS" "-P 4" info-$kbps)
		info "download limit $kbps kbit/s: A got $g kbit/s ($((g * 1000 / kbps)) per mille)"
	done
fi

if has block; then
	echo "--- block: A blocked and unblocked"
	check "clear the limit" "$(policy "$A_MAC" '{}')" 200
	ip netns exec cli ping -D -i 0.1 -w 9 8.8.8.8 >"$OUT/block-a.ping.txt" 2>&1 &
	pa=$!
	ip netns exec cl2 ping -D -i 0.1 -w 9 8.8.8.8 >"$OUT/block-b.ping.txt" 2>&1 &
	pb=$!
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 9 -i 0.5 -R -J >"$OUT/block-a.iperf.json" 2>&1 &
	ia=$!
	BG_PIDS="$pa $pb $ia"
	sleep 2
	t_block=$(now_ms)
	check "PUT blocked by IPv4" "$(policy $A_IP '{"blocked":true}')" 200
	sleep 3
	t_unblock=$(now_ms)
	check "DELETE the policy" "$(unpolicy $A_IP)" 200
	wait $pa $pb $ia
	BG_PIDS=
	check "A: no reply from 1 s to 3 s after the block" "$(replies "$OUT/block-a.ping.txt" "$t_block" 1000 3000)" 0
	between "B: replies meanwhile" "$(replies "$OUT/block-b.ping.txt" "$t_block" 1000 3000)" 15 21
	between "A: replies from 1 s to 3 s after DELETE" "$(replies "$OUT/block-a.ping.txt" "$t_unblock" 1000 3000)" 15 21
	# The TCP transfer: intervals of 0.5 s, the block from 2 s to 5 s.
	stall=$(py "max(i['sum']['bits_per_second'] for i in d['intervals'] if 3.0 <= i['sum']['start'] and i['sum']['end'] <= 5.0)" <"$OUT/block-a.iperf.json" | cut -d. -f1)
	before=$(py "min(i['sum']['bits_per_second'] for i in d['intervals'] if i['sum']['end'] <= 2.0 and i['sum']['start'] >= 0.5)" <"$OUT/block-a.iperf.json" | cut -d. -f1)
	echo "  A's TCP transfer: at least $before bit/s before, at most $stall bit/s while blocked"
	between "A's TCP transfer stalls while blocked (bit/s)" "${stall:-x}" 0 100000
	dropped=$(dev "$A_MAC" download_dropped)
	between "the block counted drops" "$dropped" 1 1000000000
fi

if has drops; then
	echo "--- drops: veer drops says why packets are dropped (docs/KERNEL.md)"
	watch() { # name command...: the report of 4 s in which the command runs
		w_name=$1
		shift
		"$VEER" drops --socket "$W/veer/api.sock" --seconds 4 --json >"$OUT/drops-$w_name.json" 2>"$OUT/drops-$w_name.err" &
		w_pid=$!
		sleep 0.7
		"$@" >"$OUT/drops-$w_name.txt" 2>&1
		wait $w_pid || bad "veer drops ($w_name): $(cut -c1-200 "$OUT/drops-$w_name.err")"
	}
	lines() { # name condition over e: the packets of the matching lines
		py "sum(e['packets'] for e in d['entries'] if $2)" <"$OUT/drops-$1.json"
	}
	why() { # the reason a kernel that gives reasons would name
		if [ "$(py "d['has_reasons']" <"$OUT/drops-$1.json")" = True ]; then echo "e['reason'] == '$2'"; else echo True; fi
	}
	check "PUT blocked" "$(policy "$A_MAC" '{"blocked":true}')" 200
	# Without -w: with it ping counts replies, not requests.
	watch blocked ip netns exec cli ping -c 10 -i 0.1 -W 1 8.8.8.8
	check "a blocked device's packets, where they came in" "$(lines blocked "$(why blocked TC_INGRESS) and e['interface'] == 'lan0' and e['transport'] == 'ICMP' and e['example']['source'] == '$A_IP' and e['example']['destination'] == '8.8.8.8'")" 10
	check "PUT upload_kbps 10000" "$(policy "$A_MAC" '{"upload_kbps":10000}')" 200
	watch limited ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 2 -u -b 40M
	between "packets over a device's limit" "$(lines limited "$(why limited TC_INGRESS) and e['interface'] == 'lan0' and e['example']['source'] == '$A_IP'")" 200 1000000
	check "DELETE" "$(unpolicy "$A_MAC")" 200
	watch closed ip netns exec cli bash -c 'for i in 1 2 3 4 5; do echo x >/dev/udp/192.168.1.1/7009; sleep 0.1; done'
	check "packets to a closed port" "$(lines closed "$(why closed NO_SOCKET) and e['example']['destination_port'] == 7009")" 5
	watch download ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 2 -R -J
	received=$(py "d['end']['sum_received']['bytes'] // 1500" <"$OUT/drops-download.txt")
	echo "  a download of $received packets of 1500 bytes; report: $(py "{k: d[k] for k in ('packets', 'handed_over', 'other_namespaces', 'not_recorded')}" <"$OUT/drops-download.json")"
	check "a download is no drop: packets of large lines on the WAN" "$(lines download "e['interface'] in ('wan0', 'veerl0', 'veerp0') and e['bytes'] > 100000")" 0
	if [ "$WAN" = pppoe ] && [ -d /sys/module/veer_kfuncs ]; then
		between "the packets the kernel module took over are counted apart" "$(py "d['handed_over']" <"$OUT/drops-download.json")" 100 100000000
	fi
	check "no program stays loaded" "$(bpftool prog show 2>/dev/null | grep -c veer_drop_watch)" 0
fi

if has delete; then
	echo "--- delete: a limit taken away"
	check "PUT download_kbps 10000" "$(policy "$A_MAC" '{"download_kbps":10000}')" 200
	g=$(transfer cli 5201 down 5 "-P 4" delete-limited)
	# A short run shows the burst the limit starts with (0.4 s at the rate).
	between "limited (kbit/s)" "$g" 8500 10800
	check "DELETE" "$(unpolicy "$A_MAC")" 200
	check "the device has no policy" "$(py "'%s/%s/%s' % (d['upload_kbps'], d['download_kbps'], d['blocked'])" <"$W/body")" 0/0/False
	g=$(transfer cli 5201 down 5 "-P 4" delete-free)
	between "back to the line's rate (kbit/s)" "$g" 50000 100000000
	check "DELETE a device that is not there" "$(unpolicy 02:00:00:00:00:99)" 404
fi

if has restart; then
	echo "--- restart: the policy, the index and the counters survive a daemon restart"
	check "PUT download_kbps 10000" "$(policy "$A_MAC" '{"download_kbps":10000}')" 200
	idx0=$(stored_index "$A_MAC")
	ip netns exec cli ping -c3 -i 0.2 8.8.8.8 >/dev/null 2>&1
	bytes0=$(dev "$A_MAC" download_bytes)
	echo "  A: index $idx0, download_bytes $bytes0"
	# Blocked as well across the restart: the policy is in the maps before
	# the new programs attach, so A gets no reply at any moment.
	check "PUT blocked and download_kbps 10000" "$(policy "$A_MAC" '{"download_kbps":10000,"blocked":true}')" 200
	sleep 1
	ip netns exec cli ping -D -i 0.05 -w 14 8.8.8.8 >"$OUT/restart-a.ping.txt" 2>&1 &
	pa=$!
	BG_PIDS=$pa
	t_stop=$(now_ms)
	stop_daemon
	check "the stop saved A" "$(stored_index "$A_MAC")" "$idx0"
	start_daemon
	wait_api
	wait_path cl2
	sleep 2
	t_up=$(now_ms)
	check "A, blocked, got no reply from the stop until 2 s after B's path was back ($((t_up - t_stop)) ms)" "$(replies "$OUT/restart-a.ping.txt" "$t_stop" 0 $((t_up - t_stop)))" 0
	check "A is still blocked" "$(dev "$A_MAC" blocked)" True
	check "PUT download_kbps 10000 alone (unblock)" "$(policy "$A_MAC" '{"download_kbps":10000}')" 200
	wait $pa
	BG_PIDS=
	wait_path
	check "A keeps its policy" "$(dev "$A_MAC" download_kbps)" 10000
	bytes1=$(dev "$A_MAC" download_bytes)
	between "A's counters did not go back" "$bytes1" "$bytes0" 100000000000000
	g=$(transfer cli 5201 down 8 "-P 4" restart-limited)
	between "the limit holds after the restart (kbit/s)" "$g" 8500 10500
	check "A keeps its index" "$(stored_index "$A_MAC")" "$idx0"
	check "DELETE after the restart" "$(unpolicy "$A_MAC")" 200
fi

# Which directions wait: available/upload/download of GET /api/devices.
pacing() { api GET /api/devices | py "'%s/%s/%s' % (d['pacing']['available'], d['pacing']['upload'], d['pacing']['download'])"; }
wait_pacing() { # want: waits up to 5 s for GET /api/devices to report it
	i=0
	until [ "$(pacing)" = "$1" ] || [ $i -ge 50 ]; do
		i=$((i + 1))
		sleep 0.1
	done
	pacing
}
# A limited run of A (4 flows) next to B's fixed rate, with A pinging the
# server meanwhile. Sets P_A, P_B (kbit/s), P_RTT (median, tenths of a
# ms), P_RTT90 (90th percentile), P_RETR (the retransmits of A's
# senders) and P_DROP (A's dropped packets in that direction).
pace_run() { # up|down name
	pr_drop0=$(dev "$A_MAC" "${1}load_dropped")
	ip netns exec cli ping -i 0.2 -w $((SECS - 2)) 8.8.8.8 >"$OUT/$2.ping.txt" 2>&1 &
	pr_ping=$!
	BG_PIDS=$pr_ping
	limited_pair "$1" "$2"
	wait $pr_ping
	BG_PIDS=
	P_A=$L_A
	P_B=$L_B
	pr_rtt=$(python3 - "$OUT/$2.ping.txt" <<'PY'
import re, sys
rtt = sorted(float(m.group(1)) for m in re.finditer(r"time=([0-9.]+) ms", open(sys.argv[1]).read()))
print("%d %d %d" % (round(rtt[len(rtt) // 2] * 10), round(rtt[len(rtt) * 9 // 10] * 10), len(rtt)) if rtt else "x x 0")
PY
)
	P_RTT=${pr_rtt%% *}
	pr_rest=${pr_rtt#* }
	P_RTT90=${pr_rest%% *}
	pr_n=${pr_rest#* }
	P_RETR=$(py "d['end']['sum_sent'].get('retransmits', 'x')" <"$OUT/$2-a.iperf.json")
	P_DROP=$(($(dev "$A_MAC" "${1}load_dropped") - pr_drop0))
	echo "  $2: ping median $P_RTT, p90 $P_RTT90 (tenths of a ms, $pr_n replies); A's senders retransmitted $P_RETR, A dropped $P_DROP"
}

if has pace; then
	echo "--- pace: with fq on the interfaces, traffic over a limit waits instead of being dropped (docs/DEVICES.md 3.6)"
	check "pacing is available (Linux 5.18 and later)" "$(api GET /api/devices | py "d['pacing']['available']")" True
	check "no fq anywhere: nothing is paced" "$(pacing)" True/False/False
	check "PUT download_kbps 10000 and upload_kbps 10000" "$(policy "$A_MAC" '{"download_kbps":10000,"upload_kbps":10000}')" 200
	pace_run down pace-drop-down
	drop_retr=$P_RETR
	drop_drop=$P_DROP
	drop_b=$P_B
	info "download, dropped over the limit: A $P_A kbit/s, ping median $P_RTT p90 $P_RTT90 (x0.1 ms), retransmits $P_RETR, drops $P_DROP"
	pace_run up pace-drop-up
	drop_retr_up=$P_RETR
	drop_drop_up=$P_DROP
	drop_b_up=$P_B
	info "upload, dropped over the limit: A $P_A kbit/s, ping median $P_RTT p90 $P_RTT90 (x0.1 ms), retransmits $P_RETR, drops $P_DROP"
	for qdev in lan0 lan1 wan0; do tc qdisc replace dev $qdev root fq || bad "tc qdisc replace dev $qdev root fq"; done
	check "fq on the bridge's ports and on wan0: both directions are paced" "$(wait_pacing True/True/True)" True/True/True
	check "the daemon logged it" "$(grep -c 'over a rate limit is paced on upload, paced on download' "$OUT/veer.log")" 1
	pace_run down pace-down
	between "paced: A downloads at 9.0..10.5 Mbit/s (kbit/s)" "$P_A" 9000 10500
	between "paced: B is not affected (kbit/s, within 15% of $drop_b)" "$P_B" $((drop_b * 85 / 100)) $((drop_b * 115 / 100))
	between "paced: the download's senders retransmit at most a fifth as often as when dropped ($drop_retr)" "$P_RETR" 0 $((drop_retr / 5))
	between "paced: A's pings wait at most the horizon, 50 ms, and a little (median, x0.1 ms)" "$P_RTT" 0 600
	info "download, paced: A $P_A kbit/s, ping median $P_RTT p90 $P_RTT90 (x0.1 ms), retransmits $P_RETR (dropped: $drop_retr), drops $P_DROP (dropped: $drop_drop)"
	pace_run up pace-up
	between "paced: A uploads at 9.0..10.5 Mbit/s (kbit/s)" "$P_A" 9000 10500
	between "paced: B is not affected (kbit/s, within 15% of $drop_b_up)" "$P_B" $((drop_b_up * 85 / 100)) $((drop_b_up * 115 / 100))
	between "paced: the upload's senders retransmit at most a fifth as often as when dropped ($drop_retr_up)" "$P_RETR" 0 $((drop_retr_up / 5))
	info "upload, paced: A $P_A kbit/s, ping median $P_RTT p90 $P_RTT90 (x0.1 ms), retransmits $P_RETR (dropped: $drop_retr_up), drops $P_DROP (dropped: $drop_drop_up)"
	policy "$A_MAC" '{"download_kbps":1000}' >/dev/null
	g=$(transfer cli 5201 down "$SECS" "-P 4" pace-1000)
	info "paced download limit 1000 kbit/s: A got $g kbit/s ($g per mille), retransmits $(py "d['end']['sum_sent'].get('retransmits', 'x')" <"$OUT/pace-1000.iperf.json")"
	tc qdisc del dev lan0 root
	check "fq gone from one port of the bridge: downloads are dropped again" "$(wait_pacing True/True/False)" True/True/False
	policy "$A_MAC" '{"download_kbps":10000}' >/dev/null
	g=$(transfer cli 5201 down 8 "-P 4" pace-dropped-again)
	between "dropped again: the limit holds (kbit/s)" "$g" 8500 10800
	for qdev in lan1 wan0; do tc qdisc del dev $qdev root; done
	check "fq gone: nothing is paced" "$(wait_pacing True/False/False)" True/False/False
	check "DELETE" "$(unpolicy "$A_MAC")" 200
fi

if has paceplugin; then
	echo "--- paceplugin: the qos plugin sets the queues (its design, section 6)"
	cp -R "$PLUGINS/qos" "$W/veer/plugins/" || exit 1
	stop_daemon
	start_daemon
	wait_api
	wait_path
	plugin_state qos true
	qos_settings() { # the record's data: prints the HTTP status
		api PUT /api/plugins/qos/resources/settings/default "{\"data\":$1,\"enabled\":true}" >/dev/null
		[ "$(cat "$W/code")" = 200 ] || api POST /api/plugins/qos/resources/settings "{\"key\":\"default\",\"data\":$1,\"enabled\":true}" >/dev/null
		cat "$W/code"
	}
	# WAN Core names the PPPoE line's port; without it the settings do.
	lines='{"interface":"wan0","upload_kbps":0,"download_kbps":0}'
	[ "$WAN" != pppoe ] || lines=
	roots() { for q in wan0 lan0 lan1 br-lan; do printf '%s=%s ' $q "$(tc qdisc show dev $q root | awk '{print $2; exit}')"; done; }
	check "nothing is paced before" "$(wait_pacing True/False/False)" True/False/False
	check "settings: queue packets over a limit" "$(qos_settings "{\"pace_limits\":true,\"lines\":[$lines]}")" 201
	check "both directions are paced" "$(wait_pacing True/True/True)" True/True/True
	check "fq on the ports" "$(roots)" "wan0=fq lan0=fq lan1=fq br-lan=noqueue "
	check "with room for 50 ms of one connection, and 16 bits to tell forwarded ones apart" "$(tc qdisc show dev wan0 root | grep -c 'flow_limit 1000p.*orphan_mask 65535')" 1
	check "PUT download_kbps 10000 and upload_kbps 10000" "$(policy "$A_MAC" '{"download_kbps":10000,"upload_kbps":10000}')" 200
	pace_run down plugin-down
	between "paced: A downloads at 9.0..10.5 Mbit/s (kbit/s)" "$P_A" 9000 10500
	between "paced: hardly any retransmits" "$P_RETR" 0 800
	pace_run up plugin-up
	between "paced: A uploads at 9.0..10.5 Mbit/s (kbit/s)" "$P_A" 9000 10500
	between "paced: hardly any retransmits" "$P_RETR" 0 800
	# With the line shaped too: cake on wan0 drops, the bridge's ports pace.
	shaped='{"interface":"wan0","upload_kbps":200000,"download_kbps":300000}'
	[ "$WAN" != pppoe ] || shaped='{"wan":"rb","upload_kbps":200000,"download_kbps":300000}'
	check "settings: the line is shaped as well" "$(qos_settings "{\"enabled\":true,\"pace_limits\":true,\"lines\":[$shaped]}")" 200
	check "only downloads are paced" "$(wait_pacing True/False/True)" True/False/True
	check "cake where the line and the LAN are shaped, fq on the ports" "$(roots)" "wan0=cake lan0=fq lan1=fq br-lan=cake "
	pace_run down plugin-shaped-down
	between "paced behind the download shaper: A downloads at 9.0..10.5 Mbit/s (kbit/s)" "$P_A" 9000 10500
	between "paced behind the download shaper: hardly any retransmits" "$P_RETR" 0 800
	check "settings off" "$(qos_settings '{}')" 200
	check "nothing is paced" "$(wait_pacing True/False/False)" True/False/False
	check "the queues are the kernel's again" "$(roots)" "wan0=noqueue lan0=noqueue lan1=noqueue br-lan=noqueue "
	check "DELETE" "$(unpolicy "$A_MAC")" 200
fi

if has off; then
	echo "--- off: device_table false"
	stop_daemon
	write_config false
	start_daemon
	wait_api
	wait_path
	check "GET /api/devices: enabled" "$(api GET /api/devices | py "d['enabled']")" False
	check "the stored devices are listed" "$(dev "$A_MAC" mac)" "$A_MAC"
	check "PUT is refused" "$(policy "$A_MAC" '{"blocked":true}')" 409
	check "runtime view: no device_table" "$(api GET /api/kernel/runtime | py "d.get('device_table', False)")" False
	g=$(transfer cli 5201 down 5 "-P 4" off-down)
	between "traffic flows (kbit/s)" "$g" 50000 100000000
fi
