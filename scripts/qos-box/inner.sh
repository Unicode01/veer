#!/bin/sh
# net.qdisc acceptance on the test box (docs/plugins/qos/DESIGN.md, section
# 2). Runs as root inside netns_wrap.sh (a private network and mount
# namespace), so nothing here touches the host's network. run.sh starts it
# and lists what has to be staged.
#
#   router (this namespace: the daemon and a probe plugin) --(q0 / p0)-- p1
#   qf0, qr0, qn0: dummy interfaces of the router; qd0: a dummy that was
#   never up; qt0: a multi-queue tap (its default root is mq)
#
# The probe plugin is the SDK's echo example (its id is compiled into the
# library, so it keeps the id native_echo): its action
# host_call relays one host call and answers {"value": ...} or
# {"error": "..."}, so every check here goes through the plugin API the way
# a real plugin's calls do.
#
# usage: inner.sh
# environment: QOS_VEER (the daemon), QOS_ECHO_LIB (libnative_echo.so for
# the machine's triple), QOS_OUT (where logs are kept), QOS_PARTS (api).
# Every check prints PASS or FAIL; the last line is "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${QOS_VEER:-$D/veer}
ECHO_LIB=${QOS_ECHO_LIB:-$D/libnative_echo.so}
OUT=${QOS_OUT:-$D/out}
PARTS=${QOS_PARTS:-api}
W=${TMPDIR:-/dev/shm}/qosbox
PORT=18154
URL=http://127.0.0.1:$PORT
TOKEN=qos-box-token-0123456789abcdef
ADMIN=qos-box-admin-0123456789abcdef
R4=10.90.0.1
P4=10.90.0.2
ID=native_echo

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
# One host call through the probe plugin: the action's result on stdout.
hc() { # method args-json
	api POST "/api/plugins/$ID/actions/host_call" "{\"payload\":{\"method\":\"$1\",\"args\":$2}}"
}
value() { # method args-json expression over the value
	hc "$1" "$2" | py "d['result']['value']$3"
}
error() { # method args-json: the error text, empty when the call succeeded
	hc "$1" "$2" | py "d['result'].get('error', '')"
}
root_of() { # interface expression: over the first item net.qdisc.list gives
	value net.qdisc.list "[{\"interface\":\"$1\"}]" "['items'][0]$2"
}
tcq() { # interface expression over q, the root qdisc as tc -j prints it
	tc -j qdisc show dev "$1" root | python3 -c "import json,sys
q=json.load(sys.stdin)[0]
print($2)" 2>/dev/null
}
plugin_state() { # true|false
	api POST "/api/plugins/$ID/state" "{\"enabled\":$1}" >/dev/null
	echo "  $ID enabled=$1: HTTP $(cat "$W/code")"
}

VEER_PID=
MODPROBE=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	[ -z "$MODPROBE" ] || sysctl -qw "kernel.modprobe=$MODPROBE"
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	echo "daemon log: $(wc -l <"$OUT/veer.log" 2>/dev/null) lines, panic lines: $(grep -ci panic "$OUT/veer.log" 2>/dev/null)"
	grep -i 'panic' "$OUT/veer.log" 2>/dev/null | cut -c1-240 | head -5
	echo "RESULT pass=$pass fail=$fail"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# --- network ---------------------------------------------------------------
ip netns add p1
ip link add q0 type veth peer name p0 netns p1
ip link set q0 up
ip addr add $R4/24 dev q0
ip netns exec p1 ip link set lo up
ip netns exec p1 ip link set p0 up
ip netns exec p1 ip addr add $P4/24 dev p0
for dev in qf0 qr0 qn0; do
	ip link add "$dev" type dummy
	ip link set "$dev" up
done
ip link add qd0 type dummy
ip tuntap add dev qt0 mode tap multi_queue
ip link set qt0 up
echo "tools: $(tc -V 2>&1 | head -1); kernel $(uname -r); sch_cake: $(modinfo -F filename sch_cake 2>&1 | head -1)"

# --- probe plugin and daemon -------------------------------------------------
TRIPLE=$(uname -m)-linux-gnu
mkdir -p "$W/veer/plugins/$ID/lib"
cp "$ECHO_LIB" "$W/veer/plugins/$ID/lib/libnative_echo.so" || exit 1
cat >"$W/veer/plugins/$ID/plugin.json" <<EOF
{
  "api_version": "v1",
  "id": "$ID",
  "name": "Qdisc Probe",
  "version": "1.0.0",
  "kind": "control",
  "stability": "lab",
  "control": {
    "library": {"$TRIPLE": {"path": "lib/libnative_echo.so", "sha256": "$(sha256sum "$ECHO_LIB" | cut -d' ' -f1)"}},
    "worker": "shared",
    "permissions": ["kv", "net.admin", "plugin.register"],
    "net_access": [
      {"interfaces": ["q0", "qf0", "qr0", "qd0", "qt0"], "operations": ["link.read", "qdisc.read", "qdisc.write"]}
    ],
    "register": {
      "actions": [{"id": "host_call", "runtime_update": "runtime_query"}]
    }
  }
}
EOF
cat >"$W/veer/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $PORT,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "plugins_enabled": true,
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
kill_daemon() { # the way a crash ends it
	kill -9 "$VEER_PID" 2>/dev/null
	wait "$VEER_PID" 2>/dev/null
	pkill -9 -f "$W/veer" 2>/dev/null
	sleep 0.5
}
start_daemon
wait_api
# A daemon built without its eBPF objects starts and serves the API, but
# forwards nothing in the kernel: what a run measures then is not Veer.
check "the daemon has its kernel dataplane" "$(grep -c 'kernel dataplane unavailable' "$OUT/veer.log")" 0
plugin_state true
sleep 1
[ "$(cat "$W/code")" = 200 ] || { echo "the probe plugin did not start: $(cut -c1-300 "$W/body")"; exit 1; }

if has api; then
	echo "--- api: a default root"
	check "tc: q0 has the kernel's default root" "$(tcq q0 "q['kind']")" noqueue
	check "list: kind" "$(root_of q0 "['kind']")" noqueue
	check "list: not owned" "$(root_of q0 "['owned']")" False
	check "delete with nothing of ours" "$(value net.qdisc.delete '[{"interface":"q0"}]' "")" False

	echo "--- api: create"
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{"bandwidth_bps":20000000,"flow_mode":"dual-srchost","nat":true,"overhead":34,"rtt_us":50000}}]')
	check "replace on a default root" "$e" ""
	check "tc: kind" "$(tcq q0 "q['kind']")" cake
	check "tc: bandwidth (bytes/s)" "$(tcq q0 "q['options']['bandwidth']")" 2500000
	check "tc: flow mode" "$(tcq q0 "q['options']['flowmode']")" dual-srchost
	check "tc: nat" "$(tcq q0 "q['options']['nat']")" True
	check "tc: overhead" "$(tcq q0 "q['options']['overhead']")" 34
	check "tc: rtt (us)" "$(tcq q0 "q['options']['rtt']")" 50000
	check "list: kind and owner" "$(root_of q0 "['kind']")/$(root_of q0 "['owned']")" cake/True
	check "list: options read back" "$(root_of q0 "['options']['bandwidth_bps']")/$(root_of q0 "['options']['flow_mode']")/$(root_of q0 "['options']['nat']")/$(root_of q0 "['options']['overhead']")/$(root_of q0 "['options']['rtt_us']")" 20000000/dual-srchost/True/34/50000
	tc qdisc show dev q0 root | sed 's/^/  /' | cut -c1-200

	echo "--- api: change"
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{"bandwidth_bps":8000000}}]')
	check "replace on our own root" "$e" ""
	check "tc: bandwidth changed" "$(tcq q0 "q['options']['bandwidth']")" 1000000
	check "tc: options left out are the defaults again (flow mode/nat/rtt)" "$(tcq q0 "q['options']['flowmode']")/$(tcq q0 "q['options']['nat']")/$(tcq q0 "q['options']['rtt']")" triple-isolate/False/100000
	check "tc: raw again" "$(tcq q0 "q['options'].get('raw')")" True
	tc qdisc show dev q0 root | sed 's/^/  /' | cut -c1-200

	echo "--- api: the rate is what was asked for (8 Mbit/s for 4 s)"
	rx0=$(ip netns exec p1 cat /sys/class/net/p0/statistics/rx_bytes)
	python3 -c "
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + 4
data = b'x' * 1200
while time.time() < end:
    try:
        s.sendto(data, ('$P4', 9))
    except OSError:
        pass
"
	sleep 0.3
	rx1=$(ip netns exec p1 cat /sys/class/net/p0/statistics/rx_bytes)
	between "bytes through in 4 s (4,000,000 asked for)" "$((rx1 - rx0))" 3600000 4400000
	s=$(hc net.qdisc.list '[{"interface":"q0","stats":true}]')
	between "stats: packets" "$(echo "$s" | py "d['result']['value']['items'][0]['stats']['packets']")" 2500 1000000
	between "stats: drops" "$(echo "$s" | py "d['result']['value']['items'][0]['stats']['drops']")" 1 100000000
	check "stats: cake tins (diffserv3)" "$(echo "$s" | py "len(d['result']['value']['items'][0]['stats']['cake']['tins'])")" 3
	check "no stats unless asked" "$(root_of q0 ".get('stats')")" None

	echo "--- api: refused"
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{"bandwidth_bps":8000000,"colour":"blue"}}]')
	contains "an unknown option is named" "$e" colour
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{"overhead":4000}}]')
	contains "an option out of range is named" "$e" overhead
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{"raw":true,"overhead":10}}]')
	contains "raw with an overhead" "$e" raw
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"htb","options":{}}]')
	contains "a kind off the list" "$e" htb
	check "tc: untouched by the refused calls" "$(tcq q0 "q['kind']")/$(tcq q0 "q['options']['bandwidth']")" cake/1000000
	e=$(error net.qdisc.replace '[{"interface":"qn0","kind":"cake","options":{}}]')
	contains "an interface outside net_access" "$e" qn0
	echo "  $e" | cut -c1-200
	check "tc: qn0 untouched" "$(tcq qn0 "q['kind']")" noqueue
	e=$(error net.qdisc.list '[{"interface":"qn0"}]')
	contains "list outside net_access" "$e" qn0

	echo "--- api: somebody else's root"
	tc qdisc add dev qf0 root fq_codel
	check "list: kind and owner" "$(root_of qf0 "['kind']")/$(root_of qf0 "['owned']")" fq_codel/False
	e=$(error net.qdisc.replace '[{"interface":"qf0","kind":"cake","options":{}}]')
	contains "replace is refused and names the kind" "$e" fq_codel
	echo "  $e" | cut -c1-200
	check "delete is not ours to do" "$(value net.qdisc.delete '[{"interface":"qf0"}]' "")" False
	check "tc: still there" "$(tcq qf0 "q['kind']")" fq_codel

	echo "--- api: delete"
	check "delete" "$(value net.qdisc.delete '[{"interface":"q0"}]' "")" True
	check "tc: the default root is back" "$(tcq q0 "q['kind']")" noqueue
	check "list: not owned" "$(root_of q0 "['kind']")/$(root_of q0 "['owned']")" noqueue/False
	check "delete again" "$(value net.qdisc.delete '[{"interface":"q0"}]' "")" False

	echo "--- api: a link that was never up (no root in the kernel's dump)"
	echo "  tc: $(tc qdisc show dev qd0 | head -1 | cut -c1-120)"
	check "list: a default root" "$(root_of qd0 "['handle']")/$(root_of qd0 "['owned']")" 0:/False
	echo "  list: kind $(root_of qd0 "['kind']")"
	e=$(error net.qdisc.replace '[{"interface":"qd0","kind":"cake","options":{"bandwidth_bps":10000000}}]')
	check "replace" "$e" ""
	check "tc: kind and bandwidth" "$(tcq qd0 "q['kind']")/$(tcq qd0 "q['options']['bandwidth']")" cake/1250000
	check "list: ours" "$(root_of qd0 "['kind']")/$(root_of qd0 "['owned']")" cake/True
	ip link set qd0 up
	check "tc: still cake once the link is up" "$(tcq qd0 "q['kind']")" cake
	check "delete" "$(value net.qdisc.delete '[{"interface":"qd0"}]' "")" True
	check "tc: the default root of an up link" "$(tcq qd0 "q['kind']")" noqueue

	echo "--- api: a multi-queue link (default root mq with one child per queue)"
	echo "  tc: $(tc qdisc show dev qt0 | wc -l) qdiscs, root $(tcq qt0 "q['kind']")"
	check "list: the root, not a child" "$(root_of qt0 "['kind']")/$(root_of qt0 "['handle']")/$(root_of qt0 "['owned']")" mq/0:/False
	e=$(error net.qdisc.replace '[{"interface":"qt0","kind":"cake","options":{"bandwidth_bps":50000000}}]')
	check "replace takes over mq" "$e" ""
	check "tc: kind and bandwidth" "$(tcq qt0 "q['kind']")/$(tcq qt0 "q['options']['bandwidth']")" cake/6250000
	check "tc: one qdisc left" "$(tc qdisc show dev qt0 | wc -l)" 1
	check "delete" "$(value net.qdisc.delete '[{"interface":"qt0"}]' "")" True
	check "tc: mq is back" "$(tcq qt0 "q['kind']")" mq

	echo "--- api: no sch_cake"
	modprobe -r sch_cake 2>/dev/null
	if [ -d /sys/module/sch_cake ]; then
		echo "  skipped: sch_cake is built in or still in use"
	else
		MODPROBE=$(sysctl -n kernel.modprobe)
		sysctl -qw kernel.modprobe=/bin/false
		e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{}}]')
		sysctl -qw "kernel.modprobe=$MODPROBE"
		MODPROBE=
		contains "the error names the module" "$e" sch_cake
		echo "  $e" | cut -c1-200
		check "tc: q0 untouched" "$(tcq q0 "q['kind']")" noqueue
		check "no lease left behind" "$(root_of q0 "['owned']")" False
		e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{}}]')
		check "replace once the module can load again" "$e" ""
		check "delete" "$(value net.qdisc.delete '[{"interface":"q0"}]' "")" True
	fi

	echo "--- api: the daemon killed, the plugin still enabled"
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{"bandwidth_bps":30000000}}]')
	check "replace" "$e" ""
	kill_daemon
	check "tc: the qdisc outlives the daemon" "$(tcq q0 "q['kind']")" cake
	start_daemon
	wait_api
	sleep 2
	check "tc: still there after the start" "$(tcq q0 "q['kind']")/$(tcq q0 "q['options']['bandwidth']")" cake/3750000
	check "list: still ours" "$(root_of q0 "['owned']")" True
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{"bandwidth_bps":40000000}}]')
	check "replace after the restart" "$e" ""
	check "tc: bandwidth" "$(tcq q0 "q['options']['bandwidth']")" 5000000

	echo "--- api: the plugin switched off"
	plugin_state false
	sleep 1
	check "tc: the default root is back" "$(tcq q0 "q['kind']")" noqueue
	check "tc: the hand-made root on qf0 stays" "$(tcq qf0 "q['kind']")" fq_codel
	plugin_state true
	sleep 1
	check "list: not owned" "$(root_of q0 "['kind']")/$(root_of q0 "['owned']")" noqueue/False

	echo "--- api: the interface replaced under a lease"
	e=$(error net.qdisc.replace '[{"interface":"qr0","kind":"cake","options":{}}]')
	check "replace on qr0" "$e" ""
	ip link del qr0
	ip link add qr0 type dummy
	ip link set qr0 up
	tc qdisc add dev qr0 root fq_codel
	check "list: the new interface's root is not ours" "$(root_of qr0 "['kind']")/$(root_of qr0 "['owned']")" fq_codel/False
	e=$(error net.qdisc.replace '[{"interface":"qr0","kind":"cake","options":{}}]')
	contains "replace is refused" "$e" fq_codel
	plugin_state false
	sleep 1
	check "tc: switching the plugin off leaves the new interface alone" "$(tcq qr0 "q['kind']")" fq_codel
	plugin_state true
	sleep 1

	echo "--- api: the daemon killed, the plugin gone before the next start"
	e=$(error net.qdisc.replace '[{"interface":"q0","kind":"cake","options":{"bandwidth_bps":30000000}}]')
	check "replace" "$e" ""
	kill_daemon
	mv "$W/veer/plugins/$ID" "$W/veer/$ID.away"
	check "tc: the qdisc is there while nothing runs" "$(tcq q0 "q['kind']")" cake
	start_daemon
	wait_api
	sleep 3
	check "tc: the start gives the default root back" "$(tcq q0 "q['kind']")" noqueue
	check "tc: qf0 as it was" "$(tcq qf0 "q['kind']")" fq_codel
fi
