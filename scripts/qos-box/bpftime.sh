#!/bin/sh
# What the terminal table costs per packet in the TC dataplane (docs/DEVICES.md,
# 2c): the time the kernel spends in the daemon's TC programs per run, with the
# table off and on, and for an older daemon as the base. Runs as root inside
# netns_wrap.sh, on the topology of limit.sh. run.sh starts it ("run.sh
# bpftime").
#
#   A  cli 192.168.1.100 -- lan0 \
#                                [br-lan 192.168.1.1]  wan0 ------- eth0  srv
#   B  cl2 192.168.1.101 -- lan1 /                203.0.113.2     203.0.113.1, 8.8.8.8
#
# The variants take turns, each in a daemon of its own, and each round starts
# one variant further (off on base, on base off, ...), so drift of the machine
# and the place in the order fall on all of them alike. The
# load is A downloading and then uploading over TCP at a fixed rate with
# segmentation offload off at both ends, so the router handles one packet
# per run. Time and runs come from the kernel's program statistics
# (kernel.bpf_stats_enabled), summed over the TC programs.
#
# With QOS_AB_VARIANTS="marks flows" it measures the marks for the LAN sender
# instead (docs/plugins/qos/DESIGN.md, section 5): both variants shape the
# upload with cake at a rate the load never reaches. "marks" has it from the
# qos plugin, with the classifier and thus with marks; "flows" from tc, with
# neither. The load is then an upload over UDP, so no ACKs, whose number
# varies, count in, and the samples are ns per packet: with marks a packet
# also runs the classifier.
#
# usage: bpftime.sh
# environment: QOS_VEER (the daemon), QOS_BASE_VEER (an older daemon; no
# base variant without it), QOS_AB_VARIANTS, QOS_PLUGINS (a directory with
# lan_core/, for marks and flows also qos/), QOS_OUT, QOS_AB_ROUNDS (5), QOS_AB_SECS (10), QOS_AB_RATE (kbit/s for
# each of the 4 streams, 50000).
# Lines "AB <round> <variant> <direction> <ns per run> <runs>" are the
# samples (marks and flows: per packet); "MEDIAN <variant> <direction> <ns>" and "DELTA ..." the
# result. Nothing here passes or fails: the numbers go into the report.
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${QOS_VEER:-$D/veer}
BASE=${QOS_BASE_VEER:-}
PLUGINS=${QOS_PLUGINS:-$D/plugins}
OUT=${QOS_OUT:-$D/out-bpftime}
ROUNDS=${QOS_AB_ROUNDS:-5}
SECS=${QOS_AB_SECS:-10}
RATE=${QOS_AB_RATE:-50000}
W=${TMPDIR:-/dev/shm}/qosab
PORT=18157
URL=http://127.0.0.1:$PORT
TOKEN=qos-ab-token-0123456789abcdef
ADMIN=qos-ab-admin-0123456789abcdef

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
ip addr add 203.0.113.2/24 dev wan0
ip route add default via 203.0.113.1
sysctl -qw net.ipv4.ip_forward=1
# One packet per run: no segmentation offload at the ends, no GRO.
for n in cli srv; do ip netns exec $n ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1; done
A_MAC=$(ip netns exec cli cat /sys/class/net/eth0/address)
ip netns exec srv iperf3 -s -B 8.8.8.8 -p 5201 >"$OUT/iperf-server.log" 2>&1 &
SRV_PIDS=$!
sysctl -qw kernel.bpf_stats_enabled=1
echo "tools: $(iperf3 --version 2>&1 | head -1); kernel $(uname -r); $(nproc) CPUs; $ROUNDS rounds of $SECS s, 4 streams of $RATE kbit/s"

# --- variants ----------------------------------------------------------------
VARIANTS="off on"
[ -z "$BASE" ] || VARIANTS="off on base"
VARIANTS=${QOS_AB_VARIANTS:-$VARIANTS}
variant_setup() { # name: its own directory, config and plugin copy
	mkdir -p "$W/$1/plugins"
	cp -R "$PLUGINS/lan_core" "$W/$1/plugins/"
	case $1 in marks | flows) cp -R "$PLUGINS/qos" "$W/$1/plugins/" ;; esac
	vs_table=false
	[ "$1" = on ] && vs_table=true
	vs_extra=
	[ "$1" = base ] || vs_extra=",
  \"device_table\": $vs_table"
	cat >"$W/$1/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$W/$1/plugins",
  "default_engine": "auto"$vs_extra
}
EOF
}
start_daemon() { # variant
	sd_bin=$VEER
	[ "$1" = base ] && sd_bin=$BASE
	(cd "$W/$1" && exec "$sd_bin" -config "$W/$1/config.json" >>"$OUT/veer-$1.log" 2>&1) &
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
	# The next daemon would find this one's shaper, not its own, and leave
	# it alone.
	case $1 in marks | flows) tc qdisc del dev wan0 root 2>/dev/null ;; esac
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
# The upload's cake: from the qos plugin (marks) or by hand (flows).
shape() { # variant
	case $1 in
	marks) ;;
	flows)
		tc qdisc replace dev wan0 root cake bandwidth 1000000kbit diffserv3 dual-srchost
		sleep 1
		echo "  flows: marks on $(grep -c 'carry a mark for their LAN sender, for' "$OUT/veer-$1.log") (log lines so far)"
		return
		;;
	*) return ;;
	esac
	api POST /api/plugins/qos/state '{"enabled":true}' >/dev/null
	sh_data='{"enabled":true,"lines":[{"interface":"wan0","link":"ethernet","upload_kbps":1000000,"download_kbps":0}]}'
	api PUT /api/plugins/qos/resources/settings/default "{\"data\":$sh_data,\"enabled\":true}" >/dev/null
	[ "$(cat "$W/code")" != 404 ] ||
		api POST /api/plugins/qos/resources/settings "{\"key\":\"default\",\"data\":$sh_data,\"enabled\":true}" >/dev/null
	i=0
	until tc filter show dev wan0 parent "$(tc qdisc show dev wan0 root | awk '{print $3}')" 2>/dev/null | grep -q veer_lan_sender; do
		i=$((i + 1))
		[ $i -lt 50 ] || { echo "$1: no classifier on wan0: HTTP $(cat "$W/code") $(cut -c1-300 "$W/body")"; exit 1; }
		sleep 0.2
	done
	sleep 1
	echo "  marks: marks on $(grep -c 'carry a mark for their LAN sender, for' "$OUT/veer-$1.log") (log lines so far)"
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
measure() { # round variant direction
	m_opts=
	[ "$3" = down ] && m_opts=-R
	case $2 in marks | flows) m_opts="-u -l 1400" ;; esac
	# shellcheck disable=SC2086 # words or none
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t 2 $m_opts -P 4 -b "${RATE}k" >/dev/null 2>&1
	m_s0=$(bpf_sample)
	# shellcheck disable=SC2086
	ip netns exec cli iperf3 -c 8.8.8.8 -p 5201 -t "$SECS" $m_opts -P 4 -b "${RATE}k" -J >"$OUT/r$1-$2-$3.iperf.json" 2>&1
	m_s1=$(bpf_sample)
	# shellcheck disable=SC2086 # two fields each
	set -- "$1" "$2" "$3" $m_s0 $m_s1
	m_runs=$(($7 - $5))
	case $2 in marks | flows) m_runs=$(py "d['end']['sum']['packets']" <"$OUT/r$1-$2-$3.iperf.json") ;; esac
	m_ns=$(( ($6 - $4) * 100 / (m_runs > 0 ? m_runs : 1) ))
	echo "AB $1 $2 $3 $((m_ns / 100)).$(printf %02d $((m_ns % 100))) $m_runs $(py "round((d['end'].get('sum_received') or d['end']['sum'])['bits_per_second'] / 1000)" <"$OUT/r$1-$2-$3.iperf.json") kbit/s"
}

[ -d "$PLUGINS/lan_core" ] || { echo "$PLUGINS/lan_core is not staged"; exit 1; }
for v in $VARIANTS; do
	variant_setup "$v"
	start_daemon "$v"
	echo "$v: kernel dataplane unavailable lines: $(grep -c 'kernel dataplane unavailable' "$OUT/veer-$v.log")"
	api POST /api/plugins/lan_core/state '{"enabled":true}' >/dev/null
	sleep 1
	echo "$v: lan_core apply_network: HTTP $(lan_apply)"
	wait_path
	echo "$v: $(bpf_sizes)"
	stop_daemon "$v"
done

round=1
while [ "$round" -le "$ROUNDS" ]; do
	for v in $(round_order "$round"); do
		start_daemon "$v"
		wait_path
		shape "$v"
		if [ "$v" = on ]; then
			p0=$(api GET /api/devices | py "[x for x in d['devices'] if x['mac'] == '$A_MAC'][0]['download_packets']")
		fi
		case $v in marks | flows) ;; *) measure "$round" "$v" down ;; esac
		measure "$round" "$v" up
		if [ "$v" = on ]; then
			p1=$(api GET /api/devices | py "[x for x in d['devices'] if x['mac'] == '$A_MAC'][0]['download_packets']")
			echo "  on: A's download_packets moved by $((p1 - p0))"
		fi
		stop_daemon "$v"
	done
	round=$((round + 1))
done >"$OUT/samples.txt" 2>&1
cat "$OUT/samples.txt"

python3 - "$OUT/samples.txt" <<'EOF'
import statistics, sys
samples = {}
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) >= 6 and f[0] == "AB":
        samples.setdefault((f[2], f[3]), []).append(float(f[4]))
med = {k: statistics.median(v) for k, v in samples.items()}
for (variant, direction), value in sorted(med.items()):
    values = samples[(variant, direction)]
    print("MEDIAN %s %s %.2f ns (min %.2f, max %.2f, %d samples)" % (variant, direction, value, min(values), max(values), len(values)))
for direction in ("down", "up"):
    for a, b in (("on", "off"), ("off", "base"), ("on", "base"), ("marks", "flows")):
        if (a, direction) in med and (b, direction) in med:
            print("DELTA %s vs %s, %s: %+.2f%%" % (a, b, direction, (med[(a, direction)] / med[(b, direction)] - 1) * 100))
EOF
