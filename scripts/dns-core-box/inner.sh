#!/bin/sh
# dns_core acceptance on the test box. Runs as root inside netns_wrap.sh
# (a private network and mount namespace), so nothing here touches the
# host's network. run.sh starts it and lists what has to be staged.
#
#   client c1 --(c0 / lan0)-- router (this namespace: the daemon and the
#   plugin's worker) --(wan0 / u0)-- upstream "up" (fakedns.py, and
#   fakehttp.py serving the subscribed list)
#                    router --(wan1 / v0)-- upstream "up2" (fakedns.py),
#   reachable only from sockets bound to wan1 (policy route, rules part)
#   client c2 --(c3 / lan1, a port of br-t made by lan_core)-- router
#   (lan part: what the LAN's DHCPv4 and RA hand out as DNS)
#
# usage: inner.sh            the acceptance run
#        DNS_PARTS="func load idle rules lan change bench" picks parts; bench
#        (not in the default) compares the latency with a bare UDP echo and
#        with dnsmasq on the same path
# environment: DNS_VEER (the daemon), DNS_PLUGINS (a directory holding
# dns_core/, and wan_core/ and lan_core/ for the lan part), DNS_OUT (where
# logs are kept).
# Every check prints PASS or FAIL; the last line is "RESULT pass=N fail=N".
set -u
D=$(cd "$(dirname "$0")" && pwd)
VEER=${DNS_VEER:-$D/veer}
PLUGINS=${DNS_PLUGINS:-$D/plugins}
OUT=${DNS_OUT:-$D/out}
PARTS=${DNS_PARTS:-func load idle rules lan change}
W=${TMPDIR:-/dev/shm}/dnsbox
PORT=18153
URL=http://127.0.0.1:$PORT
TOKEN=dns-box-token-0123456789abcdef
ADMIN=dns-box-admin-0123456789abcdef
LAN4=192.168.50.1
CL4=192.168.50.2
LAN6=fd50::1
CL6=fd50::2
WAN4=198.51.100.1
UP4=198.51.100.53
UPDEAD=198.51.100.54
UPSILENT=198.51.100.55
UPLOG=$OUT/upstream.log
# The second upstream: an address of wan0's subnet that only a socket
# bound to wan1 reaches (rule "oif wan1" -> table 77).
WAN1=10.77.0.1
UP2=198.51.100.77
UPLOG2=$OUT/upstream2.log
HTTPLOG=$OUT/http.log
HTTPCTL=$W/http.json
LISTURL=http://$UP4:8080/list.txt
SRV=$LAN4
DPORT=53
# The lan part: lan_core's bridge, the /64 it takes from the WAN's
# delegated prefix (subnet 0 of $LANPD), and the WAN's DNS servers.
LANB=br-t
LANT4=192.168.60.1
LANT6=2001:db8:60::1
CLT4=192.168.60.2
CLT6=2001:db8:60::2
LANPD=2001:db8:60::/56
WANDNS6=2001:db8:53::53
LAN_UP=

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
has() { # part
	case " $PARTS " in *" $1 "*) return 0 ;; esac
	return 1
}
now_ms() { echo $(($(date +%s%N) / 1000000)); }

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
record() { # resource key data: create or update
	api PUT "/api/plugins/dns_core/resources/$1/$2" "{\"data\":$3,\"enabled\":true}" >/dev/null
	if [ "$(cat "$W/code")" = 404 ]; then
		api POST "/api/plugins/dns_core/resources/$1" "{\"key\":\"$2\",\"data\":$3,\"enabled\":true}" >/dev/null
	fi
	case "$(cat "$W/code")" in
	200 | 201) return 0 ;;
	esac
	echo "  $1/$2 -> HTTP $(cat "$W/code"): $(cut -c1-300 "$W/body")"
	return 1
}
status_action() { api POST /api/plugins/dns_core/actions/status '{"payload":{}}'; }
stat() { status_action | py "d['result']['stats']$1"; }
state() { status_action | py "d['result']['status']['state']"; }
lookup() { api POST /api/plugins/dns_core/actions/lookup "{\"payload\":{\"name\":\"$1\",\"type\":\"$2\"}}" | py "d['result']$3"; }

q() { ip netns exec c1 dig +tries=1 +time=3 -p "$DPORT" @"$SRV" "$@" 2>&1; }
answers() { q +noall +answer "$@"; }
first() { answers "$@" | awk '{print $5; exit}'; }
ttl() { answers "$@" | awk '{print $2; exit}'; }
count() { answers "$@" | grep -c .; }
rcode() { q +noall +comments "$@" | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | tail -1; }
flags() { q +noall +comments "$@" | sed -n 's/.*flags: \([a-z ]*\);.*/\1/p' | tail -1; }
upcount() { grep -c "^$1\$" "$UPLOG" 2>/dev/null; }

UP_PID=
UP2_PID=
HTTP_PID=
SILENT_PID=
VEER_PID=
ECHO_PID=
MASQ_PID=
# shellcheck disable=SC2317 # called by the EXIT trap
cleanup() {
	[ -z "$VEER_PID" ] || { kill "$VEER_PID" 2>/dev/null; wait "$VEER_PID" 2>/dev/null; }
	[ -z "$UP_PID" ] || { kill -CONT "$UP_PID" 2>/dev/null; kill "$UP_PID" 2>/dev/null; }
	[ -z "$SILENT_PID" ] || kill "$SILENT_PID" 2>/dev/null
	[ -z "$UP2_PID" ] || kill "$UP2_PID" 2>/dev/null
	[ -z "$HTTP_PID" ] || kill "$HTTP_PID" 2>/dev/null
	[ -z "$ECHO_PID" ] || kill "$ECHO_PID" 2>/dev/null
	[ -z "$MASQ_PID" ] || kill "$MASQ_PID" 2>/dev/null
	[ -z "$LAN_UP" ] || lan_links_down
	echo "daemon log: $(wc -l <"$OUT/veer.log" 2>/dev/null) lines, panic lines: $(grep -ci panic "$OUT/veer.log" 2>/dev/null)"
	grep -i 'panic' "$OUT/veer.log" 2>/dev/null | cut -c1-240 | head -5
	echo "RESULT pass=$pass fail=$fail"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

start_upstream() {
	ip netns exec up python3 "$D/fakedns.py" "$UP4" 53 "$UPLOG" 2>>"$OUT/fakedns.err" &
	UP_PID=$!
	sleep 0.5
}
start_http() {
	ip netns exec up python3 "$D/fakehttp.py" "$UP4" 8080 "$HTTPCTL" "$HTTPLOG" 2>>"$OUT/fakehttp.err" &
	HTTP_PID=$!
	sleep 0.5
}

# --- network ---------------------------------------------------------------
ip netns add c1
ip netns add up
ip link add lan0 type veth peer name c0 netns c1
ip link add wan0 type veth peer name u0 netns up
for dev in lan0 wan0; do
	sysctl -qw "net.ipv6.conf.$dev.accept_dad=0"
	ip link set "$dev" up
done
ip addr add $LAN4/24 dev lan0
ip -6 addr add $LAN6/64 dev lan0 nodad
ip addr add $WAN4/24 dev wan0
ip netns exec c1 sysctl -qw net.ipv6.conf.c0.accept_dad=0
ip netns exec c1 ip link set lo up
ip netns exec c1 ip link set c0 up
ip netns exec c1 ip addr add $CL4/24 dev c0
ip netns exec c1 ip -6 addr add $CL6/64 dev c0 nodad
ip netns exec up ip link set lo up
ip netns exec up ip link set u0 up
for a in $UP4 $UPDEAD $UPSILENT; do ip netns exec up ip addr add "$a/24" dev u0; done
ip netns exec up ip route add 192.168.50.0/24 via $WAN4
: >"$UPLOG"
start_upstream
# An upstream that takes queries and never answers.
ip netns exec up python3 -c "
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('$UPSILENT', 53))
time.sleep(3600)" &
SILENT_PID=$!
sleep 1
LL=$(ip -6 -o addr show dev lan0 scope link | awk '{print $4}' | cut -d/ -f1 | head -1)
echo "tools: $(dig -v 2>&1 | head -1); $(python3 --version); kernel $(uname -r); $(nproc) CPUs"

# --- daemon ----------------------------------------------------------------
cp -R "$PLUGINS/dns_core" "$W/veer/plugins/"
if has lan; then
	for p in wan_core lan_core; do
		[ -d "$PLUGINS/$p" ] || { echo "the lan part needs $PLUGINS/$p"; exit 1; }
		cp -R "$PLUGINS/$p" "$W/veer/plugins/"
	done
fi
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
start_daemon
wait_api
# A daemon built without its eBPF objects starts and serves the API, but
# forwards nothing in the kernel: what a run measures then is not Veer.
check "the daemon has its kernel dataplane" "$(grep -c 'kernel dataplane unavailable' "$OUT/veer.log")" 0
plugin_line() {
	api GET /api/plugins | python3 -c '
import json, sys
d = json.load(sys.stdin)
items = d.get("plugins", d) if isinstance(d, dict) else d
for p in items if isinstance(items, list) else []:
    m = p.get("manifest", {}) if isinstance(p.get("manifest"), dict) else {}
    if (p.get("id") or m.get("id")) == "dns_core":
        iso = (p.get("runtime") or {}).get("isolation") or {}
        print("%s enabled=%s status=%s worker pids=%s restarts=%s" % (p.get("version") or m.get("version"),
              p.get("enabled"), p.get("status"), iso.get("pids"), iso.get("restart_count")))
'
}
worker_pid() {
	api GET /api/plugins | py "[p for p in d['plugins'] if p.get('id') == 'dns_core'][0]['runtime']['isolation']['pids'][0]"
}
worker_memory() {
	pid=$(worker_pid)
	[ -n "$pid" ] || return 0
	echo "  worker $pid: $(awk '/^Pss:/{p=$2} /^Rss:/{r=$2} END{printf "pss %.1f MB rss %.1f MB", p/1024, r/1024}' "/proc/$pid/smaps_rollup") threads $(awk '/^Threads:/{print $2}' "/proc/$pid/status")"
}
echo "plugin after start: $(plugin_line)"
plugin_state() { # id true|false
	api POST "/api/plugins/$1/state" "{\"enabled\":$2}" >/dev/null
	echo "  $1 enabled=$2: HTTP $(cat "$W/code")"
}
if has lan; then
	# wan_core and lan_core run only while the lan part does, so the idle
	# samples of the other parts are what they were.
	plugin_state wan_core false
	plugin_state lan_core false
fi

if has idle; then
	# The plugin not running: what the daemon alone costs here.
	case "$(plugin_line)" in *"enabled=True"*)
		api POST /api/plugins/dns_core/state '{"enabled":false}' >/dev/null
		echo "plugin switched off for the base sample: HTTP $(cat "$W/code")"
		;;
	esac
	sleep 10
	python3 "$D/wakeups_tree.py" 60 idle-no-plugin | grep -E '^==|^  [a-z]|TOTAL|^RESULT'
fi
case "$(plugin_line)" in *"enabled=True"*) ;; *)
	api POST /api/plugins/dns_core/state '{"enabled":true}' >/dev/null
	echo "plugin switched on: HTTP $(cat "$W/code") $(cut -c1-200 "$W/body")"
	;;
esac
sleep 2
echo "plugin: $(plugin_line)"
check "status with nothing configured" "$(state)" disabled
if has idle; then
	sleep 10
	WAKEUPS_TIDS=1 python3 "$D/wakeups_tree.py" 60 idle-dns-off | grep -E '^==|^  [a-z]|TOTAL|^RESULT|^    '
fi

# --- configuration ---------------------------------------------------------
record upstreams default "{\"servers\":[\"$UP4\"],\"strategy\":\"race\",\"timeout_ms\":2000}" || bad "upstreams record"
record hosts router "{\"name\":\"router.lan\",\"addresses\":[\"$LAN4\",\"$LAN6\"],\"enabled\":true}" || bad "hosts record"
record hosts dev "{\"name\":\"*.dev.lan\",\"addresses\":[\"192.168.50.10\"],\"enabled\":true}" || bad "hosts record"
settings() { # port
	record settings default "{\"enabled\":true,\"listen_interfaces\":[\"lan0\"],\"port\":$1,\"cache_entries\":10000}"
}
settings 53 || bad "settings record"
sleep 0.5
status_action >"$OUT/status-configured.json"
check "status after configuration" "$(state)" running
worker_memory
check "listeners (IPv4, IPv6, link-local)" "$(status_action | py "sum(1 for l in d['result']['status']['listeners'] if l['listening'])")" 3
echo "listening sockets:"
ss -Hlntu 'sport = :53' | awk '{print "  " $1, $5}' | sed -E 's/fe80::[0-9a-f:]+/fe80::<ll>/'
check "every DNS socket is bound to lan0" "$(ss -Hlntu 'sport = :53' | grep -vc '%lan0')" 0

if has func; then
	echo "--- forwarding and the cache"
	a1=$(first a1.test A)
	case "$a1" in 192.0.2.*) ok "a1.test answered from the upstream" ;; *) bad "a1.test: got '$a1'" ;; esac
	between "first TTL" "$(ttl a1.test A)" 299 300
	sleep 2
	check "same address from the cache" "$(first a1.test A)" "$a1"
	between "TTL counts down" "$(ttl a1.test A)" 296 298
	check "upstream saw a1.test once" "$(upcount 'udp a1.test A')" 1
	between "cache hits counted" "$(stat "['cache_hits']")" 3 99

	between "short TTL as given" "$(ttl ttl5a.test A)" 4 5
	sleep 2
	q +short ttl5a.test A >/dev/null
	check "no second upstream query before expiry" "$(upcount 'udp ttl5a.test A')" 1
	sleep 4
	between "expired entry asked again" "$(ttl ttl5a.test A)" 4 5
	check "upstream saw the expired name twice" "$(upcount 'udp ttl5a.test A')" 2

	check "NXDOMAIN passed on" "$(rcode nx1.test A)" NXDOMAIN
	check "NXDOMAIN carries the SOA" "$(q +noall +authority nx1.test A | grep -c SOA)" 1
	check "NXDOMAIN cached" "$(upcount 'udp nx1.test A')" 1
	check "empty answer is NOERROR" "$(rcode a1.test MX)" NOERROR
	check "empty answer has no records" "$(count a1.test MX)" 0
	check "empty answer cached" "$(upcount 'udp a1.test MX')" 1
	check "REFUSED passed on" "$(rcode refuse1.test A)" REFUSED

	echo "--- TCP"
	check "truncated upstream answer fetched over TCP" "$(count big1.test A)" 40
	check "upstream asked over UDP then TCP" "$(upcount 'udp big1.test A')/$(upcount 'tcp big1.test A')" 1/1
	case "$(flags +noedns +ignore big1.test A)" in *tc*) ok "large answer is truncated for a client without EDNS" ;; *) bad "no TC flag without EDNS: '$(flags +noedns +ignore big1.test A)'" ;; esac
	check "client retries over TCP and gets it all" "$(count +noedns big1.test A)" 40
	check "still one upstream TCP query" "$(upcount 'tcp big1.test A')" 1
	case "$(first +tcp a2.test A)" in 192.0.2.*) ok "query over TCP answered" ;; *) bad "TCP query: '$(q +tcp a2.test A | tail -3)'" ;; esac

	echo "--- local names"
	check "local A" "$(first router.lan A)" "$LAN4"
	check "local AAAA" "$(first router.lan AAAA)" "$LAN6"
	check "local TTL" "$(ttl router.lan A)" 60
	check "local PTR" "$(first -x $LAN4)" router.lan.
	check "local PTR (IPv6)" "$(first -x $LAN6)" router.lan.
	check "name under a wildcard" "$(first build.dev.lan A)" 192.168.50.10
	check "wildcard name, other type: NOERROR" "$(rcode build.dev.lan AAAA)" NOERROR
	check "wildcard name, other type: empty" "$(count build.dev.lan AAAA)" 0
	check "local names never reach the upstream" "$(grep -c 'router.lan\|build.dev.lan\|in-addr\|ip6.arpa' "$UPLOG")" 0
	case "$(first dev.lan A)" in 192.0.2.*) ok "the wildcard's own suffix is forwarded" ;; *) bad "dev.lan: '$(first dev.lan A)'" ;; esac

	echo "--- IPv6 transport"
	check "query to the IPv6 address" "$(SRV=$LAN6 first a1.test A)" "$a1"
	check "query to the link-local address" "$(SRV="$LL%c0" first a1.test A)" "$a1"

	echo "--- only the LAN is served"
	check "upstream side reaches the router" "$(ip netns exec up ping -c1 -W1 $LAN4 >/dev/null 2>&1 && echo yes)" yes
	check "no answer on the WAN address" "$(ip netns exec up dig +tries=1 +time=2 +short @$WAN4 a1.test A 2>/dev/null | grep -c '^192')" 0
	check "no answer on the LAN address from the WAN side" "$(ip netns exec up dig +tries=1 +time=2 +short @$LAN4 a1.test A 2>/dev/null | grep -c '^192')" 0
	check "no answer over TCP from the WAN side" "$(ip netns exec up dig +tcp +tries=1 +time=2 +short @$LAN4 a1.test A 2>/dev/null | grep -c '^192')" 0

	echo "--- slow upstream, shared queries"
	t0=$(now_ms)
	q +short slow1.test A >/dev/null
	between "slow answer waited for (ms)" "$(($(now_ms) - t0))" 300 900
	pids=
	for n in 1 2 3 4 5; do
		q +short slow2.test A >"$W/co$n" &
		pids="$pids $!"
	done
	# shellcheck disable=SC2086 # a list of pids
	wait $pids
	check "five askers answered" "$(cat "$W"/co[1-5] | grep -c '^192')" 5
	check "five askers, one upstream query" "$(upcount 'udp slow2.test A')" 1

	echo "--- lookup and flush"
	check "lookup: local name" "$(lookup router.lan A "['source']")" hosts
	check "lookup: cached name" "$(lookup a1.test A "['source']")" cache
	check "lookup: new name" "$(lookup fresh1.test A "['source']")" upstream
	check "lookup: answer data" "$(lookup a1.test A "['answers'][0]['data']")" "$a1"
	api POST /api/plugins/dns_core/actions/flush_cache '{"payload":{}}' >/dev/null
	check "flush accepted" "$(cat "$W/code")" 200
	check "cache empty after flush" "$(stat "['cache']['entries']")" 0
	q +short a1.test A >/dev/null
	check "flushed name asked again" "$(upcount 'udp a1.test A')" 2

	echo "--- upstream trouble"
	kill -STOP "$UP_PID"
	t0=$(now_ms)
	check "silent upstream: SERVFAIL" "$(ip netns exec c1 dig +tries=1 +time=8 @$LAN4 +noall +comments quiet1.test A | sed -n 's/.*status: \([A-Z]*\).*/\1/p')" SERVFAIL
	between "silent upstream: answered at the 5 s deadline (ms)" "$(($(now_ms) - t0))" 4900 5800
	check "cached name still answered" "$(first a1.test A)" "$a1"
	kill -CONT "$UP_PID"
	sleep 0.3
	between "timeouts counted" "$(stat "['timeouts']")" 1 9

	record upstreams default "{\"servers\":[\"$UPSILENT\",\"$UP4\"],\"strategy\":\"order\",\"timeout_ms\":400}" || bad "upstreams record"
	t0=$(now_ms)
	case "$(first ord1.test A)" in 192.0.2.*) ok "order: second server answers" ;; *) bad "order: no answer" ;; esac
	between "order: after the first server's timeout (ms)" "$(($(now_ms) - t0))" 400 900
	t0=$(now_ms)
	case "$(first ord1b.test A)" in 192.0.2.*) ok "order: the next new name is answered" ;; *) bad "order: no answer for the next name" ;; esac
	between "order: the silent server is not waited for again (ms)" "$(($(now_ms) - t0))" 0 250
	check "order: the silent server shows as moved back" "$(stat "['upstreams'][0]['demoted']")" True
	check "order: the answering server is not moved back" "$(stat "['upstreams'][1]['demoted']")" False
	record upstreams default "{\"servers\":[\"$UPDEAD\",\"$UP4\"],\"strategy\":\"order\",\"timeout_ms\":400}" || bad "upstreams record"
	t0=$(now_ms)
	case "$(first ord2.test A)" in 192.0.2.*) ok "order: refused port, second server answers" ;; *) bad "order after refusal: no answer" ;; esac
	between "order: at once after a refusal (ms)" "$(($(now_ms) - t0))" 0 250
	record upstreams default "{\"servers\":[\"$UPSILENT\",\"$UP4\"],\"strategy\":\"race\",\"timeout_ms\":2000}" || bad "upstreams record"
	t0=$(now_ms)
	case "$(first race1.test A)" in 192.0.2.*) ok "race: the server that answers wins" ;; *) bad "race: no answer" ;; esac
	between "race: no wait for the silent server (ms)" "$(($(now_ms) - t0))" 0 250
	api PUT /api/plugins/dns_core/resources/upstreams/default "{\"data\":{\"servers\":[\"$LAN4\"],\"strategy\":\"race\"},\"enabled\":true}" >/dev/null
	case "$(cat "$W/code")" in 2*) bad "an upstream that is the server itself was accepted" ;; *) ok "an upstream that is the server itself is refused (HTTP $(cat "$W/code"))" ;; esac
	record upstreams default "{\"servers\":[\"$UP4\"],\"strategy\":\"race\",\"timeout_ms\":2000}" || bad "upstreams record"
	check "still running after the refused change" "$(state)" running
fi

if has load; then
	echo "--- load (cached answers)"
	ip netns exec c1 "$D/dnsload" "$LAN4:53" --closed 4 --seconds 3 --names 1000 --suffix load.test | tail -1 >"$OUT/load-warm.json"
	warm=$(grep -c 'load.test A$' "$UPLOG")
	between "1000 names reached the upstream once each" "$warm" 1000 1000
	for rate in 20000 40000; do
		python3 "$D/wakeups_tree.py" 8 "load-$rate" >"$OUT/load-$rate-cpu.txt" 2>&1 &
		cpu=$!
		ip netns exec c1 "$D/dnsload" "$LAN4:53" --rate $rate --seconds 10 --names 1000 --suffix load.test >"$OUT/load-$rate.txt"
		wait $cpu
		sed -n 1,2p "$OUT/load-$rate.txt"
		grep THREADCPU "$OUT/load-$rate-cpu.txt" | head -4
		tail -1 "$OUT/load-$rate.txt" >"$OUT/load-$rate.json"
	done
	echo "  datagrams the kernel dropped at the listening sockets so far: $(ss -Hlnum 'sport = :53' | sed -n 's/.*,d\([0-9]*\)).*/\1/p' | awk '{n += $1} END {print n + 0}')"
	# The path itself (namespaces on one small VM) has a p99 of 0.5 to 1 ms
	# for a bare UDP echo and loses a few datagrams when the hypervisor
	# stalls the machine; both move with the time of day. The bench part
	# measures that floor and dnsmasq next to this server.
	between "20k qps: at most 0.05% unanswered" "$(py "d['lost']" <"$OUT/load-20000.json")" 0 100
	between "20k qps: p99 under 2 ms (us)" "$(py "d['p99_us']" <"$OUT/load-20000.json")" 1 1999
	ip netns exec c1 "$D/dnsload" "$LAN4:53" --closed 16 --seconds 5 --names 1000 --suffix load.test >"$OUT/load-closed.txt"
	sed -n 1,2p "$OUT/load-closed.txt"
	tail -1 "$OUT/load-closed.txt" >"$OUT/load-closed.json"
	between "16 clients back to back: at least 20k qps" "$(py "int(d['qps'])" <"$OUT/load-closed.json")" 20000 10000000
	check "the load never reached the upstream" "$(grep -c 'load.test A$' "$UPLOG")" "$warm"
	if command -v dnsperf >/dev/null 2>&1; then
		i=0
		while [ $i -lt 1000 ]; do echo "n$i.load.test A"; i=$((i + 1)); done >"$W/queries.txt"
		ip netns exec c1 dnsperf -s $LAN4 -d "$W/queries.txt" -l 10 -Q 20000 -c 4 2>&1 | grep -E 'Queries (sent|completed|lost)|per second|Average Latency|Latency StdDev' | sed 's/^ */  dnsperf: /'
	fi
	echo "  server counters: queries $(stat "['queries']") cache_hits $(stat "['cache_hits']") dropped $(stat "['dropped']") malformed $(stat "['malformed']")"
fi

if has bench; then
	echo "--- latency next to a bare echo and dnsmasq (same path, same load)"
	"$D/dnsload" --echo "$LAN4:5300" &
	ECHO_PID=$!
	targets="echo:5300 dns_core:53"
	if command -v dnsmasq >/dev/null 2>&1; then
		dnsmasq --keep-in-foreground --port=5354 --listen-address=$LAN4 --bind-interfaces --no-resolv --server=$UP4 \
			--cache-size=10000 --no-hosts --pid-file= --user=root --log-facility=- >"$OUT/dnsmasq.log" 2>&1 &
		MASQ_PID=$!
		targets="echo:5300 dnsmasq:5354 dns_core:53"
		echo "  $(dnsmasq --version | head -1)"
	fi
	sleep 0.5
	for t in $targets; do
		ip netns exec c1 "$D/dnsload" "$LAN4:${t#*:}" --closed 4 --seconds 3 --names 1000 --suffix bench.test | tail -1 >"$OUT/bench-warm-${t%:*}.json"
	done
	seen=$(grep -c 'bench.test A$' "$UPLOG")
	echo "  upstream saw $seen queries for the 1000 names while the caches warmed"
	thread_ticks() { # pid comm: user and system ticks of that thread
		for t in /proc/"$1"/task/*; do
			if [ "$(cat "$t/comm" 2>/dev/null)" = "$2" ]; then
				awk '{print $14, $15}' "$t/stat"
				return
			fi
		done
	}
	bench() { # label target port dnsload-arguments...
		label=$1 name=$2 port=$3
		shift 3
		# shellcheck disable=SC2086 # BENCH_PRE is a command prefix or empty
		ip netns exec c1 ${BENCH_PRE:-} "$D/dnsload" "$LAN4:$port" --seconds 10 --names 1000 --suffix bench.test "$@" | tail -1 >"$W/bench.json"
		echo "BENCH $label target=$name $(py "'qps=%d lost=%d p50=%d p90=%d p99=%d p999=%d max=%d' % (d['qps'], d['lost'], d['p50_us'], d['p90_us'], d['p99_us'], d['p999_us'], d['max_us'])" <"$W/bench.json")"
	}
	for round in 1 2 3 4 5; do
		for t in $targets; do
			bench "rate=20000 gen=free round=$round" "${t%:*}" "${t#*:}" --rate 20000
		done
	done
	# The generator kept to two CPUs, the server free to run anywhere.
	BENCH_PRE="taskset -c 2,3"
	for round in 1 2 3 4 5; do
		for t in $targets; do
			bench "rate=20000 gen=cpu2-3 round=$round" "${t%:*}" "${t#*:}" --rate 20000
		done
	done
	BENCH_PRE=
	for t in $targets; do
		bench "rate=20000 gen=free-spin round=1" "${t%:*}" "${t#*:}" --rate 20000 --pace spin
	done
	for rate in 5000 10000; do
		for t in $targets; do
			bench "rate=$rate gen=free round=1" "${t%:*}" "${t#*:}" --rate $rate
		done
	done
	for t in $targets; do
		bench "closed=16 gen=free round=1" "${t%:*}" "${t#*:}" --closed 16
	done
	wpid=$(worker_pid)
	before=$(thread_ticks "$wpid" dns)
	bench "rate=20000 gen=free round=cpu" dns_core 53 --rate 20000
	after=$(thread_ticks "$wpid" dns)
	echo "  dns thread over that run, ms of CPU per second: $(echo "$before $after" | awk '{printf "user %.0f system %.0f", ($3-$1), ($4-$2)}')"
	check "the bench never reached the upstream" "$(grep -c 'bench.test A$' "$UPLOG")" "$seen"
	kill "$ECHO_PID" 2>/dev/null
	ECHO_PID=
	[ -z "$MASQ_PID" ] || kill "$MASQ_PID" 2>/dev/null
	MASQ_PID=
fi

echo "--- memory after the tests so far"
worker_memory
if has idle; then
	echo "--- idle with DNS serving"
	sleep 15
	WAKEUPS_TIDS=1 python3 "$D/wakeups_tree.py" 60 idle-dns-on | grep -E '^==|^  [a-z]|TOTAL|^RESULT|^    '
	check "still serving after the idle minute" "$(first router.lan A)" "$LAN4"
fi

# The second uplink exists only while the rules part runs: a policy rule
# makes every route lookup of the namespace take the slow path, which the
# latency measurements of the other parts must not pay for.
second_uplink_up() {
	ip netns add up2
	ip link add wan1 type veth peer name v0 netns up2
	sysctl -qw net.ipv6.conf.wan1.accept_dad=0
	ip link set wan1 up
	ip addr add $WAN1/24 dev wan1
	ip route add $UP2/32 dev wan1 table 77
	ip rule add oif wan1 lookup 77
	# The answers from $UP2 come in on wan1 although the main table says wan0.
	RP_ALL=$(sysctl -n net.ipv4.conf.all.rp_filter)
	sysctl -qw net.ipv4.conf.all.rp_filter=0
	sysctl -qw net.ipv4.conf.wan1.rp_filter=0
	ip netns exec up2 ip link set lo up
	ip netns exec up2 ip link set v0 up
	ip netns exec up2 ip addr add $UP2/24 dev v0
	ip netns exec up2 ip route add 10.77.0.0/24 dev v0
}
second_uplink_down() {
	[ -z "$UP2_PID" ] || { kill "$UP2_PID" 2>/dev/null; wait "$UP2_PID" 2>/dev/null; }
	UP2_PID=
	ip rule del oif wan1 lookup 77 2>/dev/null
	ip link del wan1 2>/dev/null
	ip netns del up2 2>/dev/null
	sysctl -qw net.ipv4.conf.all.rp_filter="$RP_ALL"
}

if has rules; then
	echo "--- rules: blocking, split upstream groups, a subscribed list"
	second_uplink_up
	# Worker PSS in kB.
	worker_pss() { awk '/^Pss:/{print $2}' "/proc/$(worker_pid)/smaps_rollup" 2>/dev/null; }
	list_state() { status_action | py "d['result']['lists']['big']$1"; }
	# Waits until the list's revision passes $1; prints the seconds taken.
	wait_list() {
		i=0
		while [ $i -lt 240 ]; do
			r=$(list_state "['revision']")
			[ -n "$r" ] && [ "$r" -gt "$1" ] 2>/dev/null && break
			i=$((i + 1))
			sleep 0.5
		done
		echo $((i / 2))
	}
	set_list() { # version [ranges]
		printf '{"count": 500000, "version": %s, "ranges": %s}\n' "$1" "${2:-true}" >"$HTTPCTL"
	}
	block_settings() { # zero | nxdomain
		record settings default "{\"enabled\":true,\"listen_interfaces\":[\"lan0\"],\"port\":53,\"cache_entries\":10000,\"block_response\":\"$1\"}"
	}
	settings 53 || bad "settings record"
	sleep 1
	if has idle; then
		python3 "$D/wakeups_tree.py" 60 idle-before-rules | tee "$OUT/idle-before-rules.txt" | grep -E '^  TOTAL|^RESULT'
	fi

	: >"$UPLOG2"
	ip netns exec up2 python3 "$D/fakedns.py" "$UP2" 53 "$UPLOG2" 10.77.0 2>>"$OUT/fakedns2.err" &
	UP2_PID=$!
	set_list 0
	: >"$HTTPLOG"
	start_http
	check "the second upstream is not reachable unbound" "$(dig +tries=1 +time=2 +short @$UP2 x.corp.test A 2>/dev/null | grep -c '^[0-9]')" 0
	record upstreams office "{\"servers\":[\"$UP2\"],\"strategy\":\"race\",\"timeout_ms\":2000,\"interface\":\"wan1\"}" || bad "upstreams office"
	record upstreams nobind "{\"servers\":[\"$UP2\"],\"strategy\":\"race\",\"timeout_ms\":2000}" || bad "upstreams nobind"
	record rules corp '{"name":"Corp","action":"forward","upstream":"office","domains":["corp.test"]}' || bad "rules corp"
	record rules lost '{"name":"Lost","action":"forward","upstream":"nobind","domains":["lost.test"]}' || bad "rules lost"
	record rules ads '{"name":"Ads","action":"block","domains":["ads.test","=exact.ads2.test"]}' || bad "rules ads"
	record rules okay '{"name":"Okay","action":"allow","domains":["ok.ads.test"]}' || bad "rules okay"
	t0=$(now_ms)
	record rules big "{\"name\":\"Big\",\"action\":\"block\",\"url\":\"$LISTURL\",\"interval_hours\":1}" || bad "rules big"
	echo "  first fetch of the 500,000-name list: $(wait_list 0) s"
	echo "  list state: $(status_action | py "d['result']['lists']['big']")" | cut -c1-400
	check "the list was fetched" "$(list_state "['state']")" ok
	check "every name of the list is in the table" "$(list_state "['entries']")" 501000
	echo "  fetched in $(($(now_ms) - t0)) ms with $(grep -c ' status=206 ' "$HTTPLOG") ranged requests"
	check "the download was ranged" "$(grep -c ' status=200 ' "$HTTPLOG")" 0
	check "status: running" "$(state)" running

	echo "--- split by suffix"
	case "$(first h1.corp.test A)" in 10.77.0.*) ok "corp.test went to the wan1 group" ;; *) bad "corp.test: got '$(first h1.corp.test A)'" ;; esac
	check "the wan1 upstream saw it" "$(grep -c '^udp h1.corp.test A$' "$UPLOG2")" 1
	check "the default upstream did not" "$(upcount 'udp h1.corp.test A')" 0
	case "$(first h1.other.test A)" in 192.0.2.*) ok "other names go to default" ;; *) bad "other.test: got '$(first h1.other.test A)'" ;; esac
	check "a group without the interface cannot reach that server: SERVFAIL" "$(ip netns exec c1 dig +tries=1 +time=8 @$LAN4 +noall +comments x.lost.test A | sed -n 's/.*status: \([A-Z]*\).*/\1/p')" SERVFAIL
	check "lookup: forwarded to group" "$(lookup h2.corp.test A "['upstream']")" office

	echo "--- blocking"
	check "zero: A" "$(first x.ads.test A)" 0.0.0.0
	check "zero: AAAA" "$(first x.ads.test AAAA)" ::
	check "zero: TTL 60" "$(ttl x.ads.test A)" 60
	check "zero: HTTPS is an empty NOERROR" "$(rcode x.ads.test HTTPS)/$(count x.ads.test HTTPS)" NOERROR/0
	check "zero: the empty answer carries an SOA" "$(q +noall +authority x.ads.test HTTPS | grep -c SOA)" 1
	check "exact entry" "$(first exact.ads2.test A)" 0.0.0.0
	case "$(first sub.exact.ads2.test A)" in 192.0.2.*) ok "below an exact entry is not blocked" ;; *) bad "sub.exact.ads2.test: '$(first sub.exact.ads2.test A)'" ;; esac
	case "$(first ok.ads.test A)" in 192.0.2.*) ok "allow beats block" ;; *) bad "ok.ads.test: '$(first ok.ads.test A)'" ;; esac
	check "list entry" "$(first n123.blk.test A)" 0.0.0.0
	check "last list entry" "$(first n499999.blk.test A)" 0.0.0.0
	check "blocked names never reach the upstream" "$(grep -cE '^udp (x\.ads\.test|exact\.ads2\.test|n[0-9]+\.blk\.test) ' "$UPLOG")" 0
	check "lookup: blocked by the list" "$(lookup n5.blk.test A "['source']")/$(lookup n5.blk.test A "['rule']")" blocked/big
	block_settings nxdomain || bad "settings record"
	sleep 0.3
	check "nxdomain: rcode" "$(rcode n7.blk.test A)" NXDOMAIN
	check "nxdomain: carries an SOA" "$(q +noall +authority n7.blk.test A | grep -c SOA)" 1
	block_settings zero || bad "settings record"
	sleep 0.3
	check "zero again" "$(first n7.blk.test A)" 0.0.0.0
	between "blocked counted" "$(stat "['blocked']")" 10 100000

	echo "--- memory with the list"
	worker_memory
	between "worker PSS after the list loaded (kB)" "$(worker_pss)" 1 30720
	for v in 1 2 3; do
		set_list $v
		rev=$(list_state "['revision']")
		api POST /api/plugins/dns_core/actions/refresh_lists '{"payload":{"key":"big"}}' >/dev/null
		echo "  refresh $v: $(wait_list "$rev") s, HTTP $(cat "$W/code")"
		check "refresh $v: a new table" "$(list_state "['revision']")" $((rev + 1))
		check "refresh $v: its own names" "$(first v$v-5.blk.test A)" 0.0.0.0
	done
	worker_memory
	between "worker PSS after 3 refreshes (kB)" "$(worker_pss)" 1 30720
	rev=$(list_state "['revision']")
	api POST /api/plugins/dns_core/actions/refresh_lists '{"payload":{}}' >/dev/null
	sleep 3
	check "an unchanged list keeps its table" "$(list_state "['revision']")/$(list_state "['state']")" "$rev/ok"
	check "it was asked with If-None-Match: 304" "$(tail -1 "$HTTPLOG" | grep -c ' status=304 ')" 1

	echo "--- no query lost while tables change"
	ip netns exec c1 "$D/dnsload" "$LAN4:53" --rate 5000 --seconds 40 --names 1000 --suffix blk.test >"$OUT/rules-swap.txt" &
	load=$!
	sleep 1
	for v in 4 5; do
		set_list $v
		rev=$(list_state "['revision']")
		api POST /api/plugins/dns_core/actions/refresh_lists '{"payload":{"key":"big"}}' >/dev/null
		echo "  refresh $v under load: $(wait_list "$rev") s"
	done
	n=0
	while [ $n -lt 10 ]; do
		record rules ads "{\"name\":\"Ads\",\"action\":\"block\",\"domains\":[\"ads.test\",\"=exact.ads2.test\",\"swap$n.test\"]}" || bad "rules ads"
		n=$((n + 1))
		sleep 1
	done
	wait $load
	sed -n 1,2p "$OUT/rules-swap.txt"
	tail -1 "$OUT/rules-swap.txt" >"$OUT/rules-swap.json"
	check "every query answered while tables changed" "$(py "d['lost']" <"$OUT/rules-swap.json")" 0
	check "every answer was the blocked one (NOERROR)" "$(py "d['failures']" <"$OUT/rules-swap.json")" 0
	between "queries sent" "$(py "d['sent']" <"$OUT/rules-swap.json")" 190000 210000
	worker_memory
	between "worker PSS after 5 refreshes and 10 rule changes (kB)" "$(worker_pss)" 1 30720

	echo "--- daemon restarted with the list server gone"
	kill "$HTTP_PID" 2>/dev/null
	wait "$HTTP_PID" 2>/dev/null
	HTTP_PID=
	requests=$(grep -c . "$HTTPLOG")
	rev=$(list_state "['revision']")
	kill "$VEER_PID"
	wait "$VEER_PID" 2>/dev/null
	start_daemon
	i=0
	while [ $i -lt 80 ] && [ "$(first n77.blk.test A)" != 0.0.0.0 ]; do
		i=$((i + 1))
		sleep 0.25
	done
	wait_api
	check "after the restart the list blocks from the stored table" "$(first n77.blk.test A)" 0.0.0.0
	check "and the newest version of it" "$(first v5-9.blk.test A)" 0.0.0.0
	check "the stored list kept its revision" "$(list_state "['revision']")/$(list_state "['state']")" "$rev/ok"
	check "nothing was fetched" "$(grep -c . "$HTTPLOG")" "$requests"
	worker_memory
	between "worker PSS after the restart (kB)" "$(worker_pss)" 1 30720

	if has idle; then
		echo "--- idle with rules and a list"
		sleep 10
		python3 "$D/wakeups_tree.py" 60 idle-rules | tee "$OUT/idle-rules.txt" | grep -E '^  [a-z]|TOTAL|^RESULT'
		before=$(sed -n 's/^RESULT .* wakeups_per_s=\([0-9.]*\) .*/\1/p' "$OUT/idle-before-rules.txt")
		after=$(sed -n 's/^RESULT .* wakeups_per_s=\([0-9.]*\) .*/\1/p' "$OUT/idle-rules.txt")
		check "idle wakeups with rules no more than without (+0.5/s): $before -> $after" "$(echo "$before $after" | awk '{print ($2 <= $1 + 0.5) ? "yes" : "no"}')" yes
	fi
	# What follows runs without rules.
	for key in corp lost ads okay big; do
		api DELETE "/api/plugins/dns_core/resources/rules/$key" >/dev/null
	done
	for key in office nobind; do
		api DELETE "/api/plugins/dns_core/resources/upstreams/$key" >/dev/null
	done
	sleep 0.5
	second_uplink_down
	check "rules removed: state" "$(state)" running
	check "rules removed: the list state went too" "$(status_action | py "len(d['result']['lists'])")" 0
fi

# The lan part's own links: a client namespace c2 behind lan1, which
# lan_core makes a port of br-t. Also called from cleanup.
lan_links_up() {
	ip netns add c2
	ip link add lan1 type veth peer name c3 netns c2
	sysctl -qw net.ipv6.conf.lan1.accept_dad=0
	ip link set lan1 up
	ip netns exec c2 sysctl -qw net.ipv6.conf.c3.accept_dad=0
	ip netns exec c2 sysctl -qw net.ipv6.conf.c3.accept_ra=0
	ip netns exec c2 ip link set lo up
	ip netns exec c2 ip link set c3 up
	# Static addresses for dig; the DHCP and RA probes do not need them.
	ip netns exec c2 ip addr add $CLT4/24 dev c3
	ip netns exec c2 ip -6 addr add $CLT6/64 dev c3 nodad
	LAN_UP=1
}
lan_links_down() {
	ip netns del c2 2>/dev/null
	ip link del lan1 2>/dev/null
	ip link del $LANB 2>/dev/null
	ip link del veert0 2>/dev/null
	LAN_UP=
}

if has lan; then
	echo "--- lan: the DNS a LAN hands out (lan_core dns_mode local)"
	lan_links_up
	plugin_state wan_core true
	plugin_state lan_core true
	sleep 1
	act() { # plugin action payload: prints the HTTP status, the body in $W/body
		api POST "/api/plugins/$1/actions/$2" "{\"payload\":$3}" >/dev/null
		cat "$W/code"
	}
	lc() { ip netns exec c2 python3 "$D/lanclient.py" "$@" 2>/dev/null; }
	# Option 6 of a DHCPOFFER ("none" when nothing answered).
	opt6() {
		v=$(lc dhcp4 c3 "${1:-2}" | py "(' '.join(d['dns']) or 'empty') if 'dns' in d else 'none'")
		echo "${v:-none}"
	}
	# The RDNSS of a solicited RA. The router answers solicitations at most
	# every 3 s, hence the timeout.
	rdnss() {
		v=$(lc ra c3 5 | py "(' '.join(d['rdnss']) or 'empty') if 'rdnss' in d else 'none'")
		echo "${v:-none}"
	}
	lan_local() { # field of lan_core's status.dns.local
		api GET /api/plugins/lan_core/resources/status | py "[r for r in d['records'] if r['key'] == 't'][0]['data']['dns']['local']$1"
	}
	lan_dns() { # field of lan_core's status.dns
		api GET /api/plugins/lan_core/resources/status | py "[r for r in d['records'] if r['key'] == 't'][0]['data']['dns']$1"
	}
	lan_profile() { # profile fields (JSON members)
		check "lan_core apply_network ($1)" "$(act lan_core apply_network "{\"lan_id\":\"t\",\"profile\":{$1}}")" 200
	}
	# Polls option 6 until it is $1; prints the ms taken, or "timeout"
	# after $2 ms.
	wait_opt6() {
		w0=$(now_ms)
		while :; do
			[ "$(opt6 0.3)" = "$1" ] && { echo $(($(now_ms) - w0)); return 0; }
			[ $(($(now_ms) - w0)) -gt "$2" ] && { echo timeout; return 1; }
			sleep 0.2
		done
	}
	# Option 6 about every 200 ms for $1 seconds, one line per sample.
	sample_opt6() {
		s_end=$(($(now_ms) + $1 * 1000))
		: >"$2"
		while [ "$(now_ms)" -lt "$s_end" ]; do
			opt6 0.2 >>"$2"
			sleep 0.2
		done
	}
	samples() { # file: "local/wan/none/other" counts
		echo "$(grep -cx "$LANT4" "$1")/$(grep -c "$UP4" "$1")/$(grep -cx none "$1")/$(grep -cvx "$LANT4\\|none\\|.*$UP4.*" "$1")"
	}
	dns_settings() { # enabled listen_interfaces(JSON)
		record settings default "{\"enabled\":$1,\"listen_interfaces\":$2,\"port\":53,\"cache_entries\":10000}"
	}

	# A WAN with a delegated prefix and DNS servers: a static, usable
	# session on wan_core's own dummy link (wan_core may only manage veer*
	# links). prepare_handoff alone would not do: its status carries no
	# prefix or DNS servers and is written disabled.
	check "wan_core session" "$(act wan_core apply_session "{\"wan_id\":\"t\",\"local_interface\":\"veert0\",\"session\":{\"driver\":\"static\",\"state\":\"up\",\"usable\":true,\"dns_servers\":[\"$UP4\",\"$WANDNS6\"],\"pd_prefix\":\"$LANPD\"}}")" 200
	[ "$(cat "$W/code")" = 200 ] || echo "  $(cut -c1-300 "$W/body")"
	dns_settings true "[\"lan0\",\"$LANB\"]" || bad "settings record"
	# First as auto: the WAN's servers, and the reference for idle.
	lan_profile "\"bridge\":\"$LANB\",\"ports\":[\"lan1\"],\"addresses\":[\"$LANT4/24\"],\"dhcpv4_enabled\":true,\"dns_mode\":\"auto\",\"auto_egress_nat\":false,\"wan_ref\":\"t\",\"wan_egress_interface\":\"wan0\""
	[ "$(cat "$W/code")" = 200 ] || echo "  $(cut -c1-300 "$W/body")"
	check "auto: option 6 is the WAN's server" "$(wait_opt6 "$UP4" 15000 >/dev/null && opt6)" "$UP4"
	check "auto: RDNSS is the WAN's server" "$(rdnss)" "$WANDNS6"
	check "auto: no dns.local in the status" "$(lan_dns ".get('local')")" None
	ip -br addr show dev $LANB | sed 's/^/  /'
	if has idle; then
		# A new bridge port reports its state once more about 15 s after it
		# joined (the kernel's forward delay), and LAN Core applies again on
		# that: sample after it, or the reference holds that one apply.
		sleep 25
		python3 "$D/wakeups_tree.py" 60 idle-lan-auto | tee "$OUT/idle-lan-auto.txt" | grep -E '^  TOTAL|^RESULT'
	fi

	echo "--- lan: local, DNS Core listening"
	lan_profile '"dns_mode":"local"'
	lt0=$(now_ms)
	got=$(wait_opt6 "$LANT4" 10000)
	check "local: option 6 is the gateway address" "$(opt6)" "$LANT4"
	echo "  handed out $got ms after the apply ($(($(now_ms) - lt0)) ms in all)"
	check "local: state" "$(lan_local "['state']")" active
	check "local: status names the addresses" "$(lan_local "['ipv4']")/$(lan_local "['ipv6']")" "['$LANT4']/['$LANT6']"
	check "local: dns.source" "$(lan_dns "['source']")" dns_core
	check "local: RDNSS is the gateway address in the /64" "$(rdnss)" "$LANT6"
	d6=$(lc dhcp6 c3 2 | py "(' '.join(d['dns']) or 'empty') if 'dns' in d else d.get('error', 'none')")
	# The host serves DHCPv6 only for single-address plans, not for a
	# LAN's /64: a missing answer is expected here.
	echo "  DHCPv6 Information-request: ${d6:-none}"
	case "$d6" in no\ DHCPv6*) ;; *) check "local: DHCPv6 DNS is the gateway address" "$d6" "$LANT6" ;; esac
	check "local: the client resolves a local name at the address it got" "$(ip netns exec c2 dig +tries=1 +time=3 +short @$LANT4 router.lan A 2>&1)" "$LAN4"
	check "local: and at the IPv6 address" "$(ip netns exec c2 dig +tries=1 +time=3 +short @$LANT6 router.lan A 2>&1)" "$LAN4"
	check "dns_local_status: managed and bound" "$(act lan_core dns_local_status "{\"bridge\":\"$LANB\"}" >/dev/null; py "'%s/%s' % (d['result']['bridges']['$LANB']['managed'], d['result']['bridges']['$LANB']['bound'])" <"$W/body")" True/True

	echo "--- lan: DNS Core turned off and on"
	dns_settings false "[\"lan0\",\"$LANB\"]" || bad "settings record"
	between "settings off: option 6 moves to the WAN (ms)" "$(wait_opt6 "$UP4" 10000)" 0 5000
	check "settings off: RDNSS moves too" "$(rdnss)" "$WANDNS6"
	check "settings off: state and code" "$(lan_local "['state']")/$(lan_local "['code']")" fallback/disabled
	echo "  reason: $(lan_local "['reason']")"
	dns_settings true "[\"lan0\",\"$LANB\"]" || bad "settings record"
	between "settings on: option 6 back to the gateway (ms)" "$(wait_opt6 "$LANT4" 10000)" 0 5000
	check "settings on: RDNSS back" "$(rdnss)" "$LANT6"

	plugin_state dns_core false
	between "plugin off: option 6 moves to the WAN (ms)" "$(wait_opt6 "$UP4" 10000)" 0 5000
	check "plugin off: code" "$(lan_local "['code']")" not_installed
	check "plugin off: RDNSS moves too" "$(rdnss)" "$WANDNS6"
	plugin_state dns_core true
	between "plugin on: option 6 back to the gateway (ms)" "$(wait_opt6 "$LANT4" 15000)" 0 10000
	check "plugin on: RDNSS back" "$(rdnss)" "$LANT6"

	dns_settings true '["lan0"]' || bad "settings record"
	between "bridge not listed: option 6 moves to the WAN (ms)" "$(wait_opt6 "$UP4" 10000)" 0 5000
	check "bridge not listed: code" "$(lan_local "['code']")" not_listed
	dns_settings true "[\"lan0\",\"$LANB\"]" || bad "settings record"
	between "bridge listed again: option 6 back (ms)" "$(wait_opt6 "$LANT4" 10000)" 0 5000

	echo "--- lan: port 53 on the gateway held by another program"
	dns_settings false "[\"lan0\",\"$LANB\"]" || bad "settings record"
	wait_opt6 "$UP4" 10000 >/dev/null
	python3 -c "
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('$LANT4', 53))
time.sleep(45)" &
	hold=$!
	sleep 0.5
	lt0=$(now_ms)
	dns_settings true "[\"lan0\",\"$LANB\"]" || echo "  (settings write reported the busy port)"
	sleep 5
	check "held port: still the gateway address while waiting" "$(opt6)" "$LANT4"
	check "held port: state and code" "$(lan_local "['state']")/$(lan_local "['code']")" pending/not_bound
	got=$(wait_opt6 "$UP4" 40000)
	[ "$got" = timeout ] || got=$(($(now_ms) - lt0))
	between "held port: falls back to the WAN after 30 s (ms since enabled)" "$got" 29000 36000
	check "held port: state and code after the wait" "$(lan_local "['state']")/$(lan_local "['code']")" fallback/not_bound
	echo "  reason: $(lan_local "['reason']")"
	kill $hold 2>/dev/null
	wait $hold 2>/dev/null
	lt0=$(now_ms)
	got=$(wait_opt6 "$LANT4" 70000)
	check "port freed: the gateway address again" "$(opt6)" "$LANT4"
	# DNS Core binds on its next retry (2 s doubling to 60 s) or on the next
	# address event of the bridge; here LAN Core's own fallback apply is
	# followed by one, so this is quicker than a router with nothing going on.
	echo "  back $got ms after the port was freed"

	echo "--- lan: backup"
	lan_profile '"dns_mode":"local","dns_local_backup":true'
	sleep 1
	o=$(opt6)
	echo "  option 6: $o"
	echo "  RDNSS: $(rdnss)"
	# The router first: clients ask the first server first.
	check "backup: option 6 is the gateway, then the WAN's server" "$o" "$LANT4 $UP4"
	check "backup: status says the same" "$(lan_dns "['ipv4_servers']")" "['$LANT4', '$UP4']"
	check "backup: RDNSS is the gateway, then the WAN's server" "$(rdnss)" "$LANT6 $WANDNS6"
	lan_profile '"dns_mode":"local","dns_local_backup":false'
	check "backup off: the gateway alone" "$(wait_opt6 "$LANT4" 5000 >/dev/null; opt6)" "$LANT4"

	echo "--- lan: DNS Core's worker killed (option 6 every 200 ms)"
	wpid=$(worker_pid)
	sample_opt6 15 "$OUT/lan-kill.txt" &
	spid=$!
	sleep 1
	if [ -n "$wpid" ]; then kill -9 "$wpid"; else bad "no dns_core worker found"; fi
	wait $spid
	check "worker killed: no WAN or other sample (wan/other)" "$(samples "$OUT/lan-kill.txt" | cut -d/ -f2,4)" 0/0
	echo "  samples local/wan/none/other: $(samples "$OUT/lan-kill.txt")"
	check "worker killed: last sample" "$(tail -1 "$OUT/lan-kill.txt")" "$LANT4"

	echo "--- lan: daemon restarted (option 6 every 200 ms)"
	sample_opt6 30 "$OUT/lan-restart.txt" &
	spid=$!
	sleep 1
	kill "$VEER_PID"
	wait "$VEER_PID" 2>/dev/null
	lt0=$(now_ms)
	start_daemon
	wait_api
	echo "  API back after $(($(now_ms) - lt0)) ms"
	wait $spid
	check "daemon restart: no WAN or other sample (wan/other)" "$(samples "$OUT/lan-restart.txt" | cut -d/ -f2,4)" 0/0
	echo "  samples local/wan/none/other: $(samples "$OUT/lan-restart.txt")"
	check "daemon restart: last sample" "$(tail -1 "$OUT/lan-restart.txt")" "$LANT4"
	check "daemon restart: state" "$(lan_local "['state']")" active
	check "daemon restart: RDNSS" "$(rdnss)" "$LANT6"

	if has idle; then
		echo "--- lan: idle in local mode"
		sleep 10
		python3 "$D/wakeups_tree.py" 60 idle-lan-local | tee "$OUT/idle-lan-local.txt" | grep -E '^  [a-z]|TOTAL|^RESULT'
		before=$(sed -n 's/^RESULT .* wakeups_per_s=\([0-9.]*\) .*/\1/p' "$OUT/idle-lan-auto.txt")
		after=$(sed -n 's/^RESULT .* wakeups_per_s=\([0-9.]*\) .*/\1/p' "$OUT/idle-lan-local.txt")
		check "idle wakeups in local mode no more than in auto (+0.5/s): $before -> $after" "$(echo "$before $after" | awk '{print ($2 <= $1 + 0.5) ? "yes" : "no"}')" yes
	fi

	# What follows runs without the LAN.
	check "lan_core teardown" "$(act lan_core teardown '{"lan_id":"t"}')" 200
	check "wan_core teardown" "$(act wan_core teardown '{"wan_id":"t","forget":true}')" 200
	plugin_state lan_core false
	plugin_state wan_core false
	settings 53 || bad "settings record"
	lan_links_down
	sleep 0.5
	check "lan removed: state" "$(state)" running
fi

if has change; then
	echo "--- changes while running"
	ip addr add 192.168.51.1/24 dev lan0
	ip netns exec c1 ip addr add 192.168.51.2/24 dev c0
	t0=$(now_ms)
	got=
	i=0
	while [ $i -lt 25 ]; do
		got=$(SRV=192.168.51.1 q +time=1 +short router.lan A | grep -c "^$LAN4\$")
		[ "$got" = 1 ] && break
		i=$((i + 1))
		sleep 0.2
	done
	check "a new address on lan0 is served" "$got" 1
	echo "  served $(($(now_ms) - t0)) ms after the address appeared"
	ip addr del 192.168.51.1/24 dev lan0
	sleep 1.5
	check "listener closed with its address" "$(status_action | py "sum(1 for l in d['result']['status']['listeners'] if l['listening'])")" 3
	check "state after the address went" "$(state)" running

	settings 5353 || bad "settings record"
	sleep 0.3
	check "new port answers" "$(DPORT=5353 first router.lan A)" "$LAN4"
	check "old port closed" "$(q +time=1 +short router.lan A | grep -c "^$LAN4\$")" 0
	api PUT /api/plugins/dns_core/resources/settings/default '{"data":{"enabled":true,"listen_interfaces":["lan0"],"port":0},"enabled":true}' >/dev/null
	case "$(cat "$W/code")" in 2*) bad "port 0 was accepted" ;; *) ok "invalid settings refused (HTTP $(cat "$W/code"))" ;; esac
	check "serving goes on after refused settings" "$(DPORT=5353 first router.lan A)" "$LAN4"
	settings 53 || bad "settings record"
	sleep 0.3
	check "port 53 again" "$(first router.lan A)" "$LAN4"

	record settings default '{"enabled":true,"listen_interfaces":["lan0","nosuch0"],"port":53}' || bad "settings record"
	sleep 0.3
	check "missing interface: degraded" "$(state)" degraded
	check "missing interface: lan0 still served" "$(first router.lan A)" "$LAN4"
	settings 53 || bad "settings record"

	# Someone else holds the port: the plugin retries until it is free.
	record settings default '{"enabled":false,"listen_interfaces":["lan0"],"port":53}' || bad "settings record"
	sleep 0.3
	check "disabled: state" "$(state)" disabled
	check "disabled: sockets closed" "$(ss -Hlntu 'sport = :53' | grep -c .)" 0
	python3 -c "
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('$LAN4', 53))
time.sleep(4)" &
	hold=$!
	sleep 0.5
	settings 53 || echo "  (settings write reported the busy port)"
	sleep 0.5
	check "busy port: degraded" "$(state)" degraded
	wait $hold
	i=0
	while [ $i -lt 40 ] && [ "$(state)" != running ]; do
		i=$((i + 1))
		sleep 0.25
	done
	check "busy port freed: running again" "$(state)" running
	check "serving after the retry" "$(first router.lan A)" "$LAN4"

	echo "--- worker killed"
	wpid=$(worker_pid)
	if [ -n "$wpid" ]; then
		kill -9 "$wpid"
		i=0
		while [ $i -lt 60 ] && [ "$(q +time=1 +short router.lan A | grep -c "^$LAN4\$")" != 1 ]; do
			i=$((i + 1))
			sleep 0.25
		done
		check "serving again after the worker was killed" "$(first router.lan A)" "$LAN4"
		echo "  back after about $((i * 250)) ms"
	else
		bad "no worker process found"
	fi

	echo "--- daemon restarted"
	kill "$VEER_PID"
	wait "$VEER_PID" 2>/dev/null
	check "daemon stopped: sockets closed" "$(ss -Hlntu 'sport = :53' | grep -c .)" 0
	t0=$(now_ms)
	start_daemon
	i=0
	while [ $i -lt 80 ] && [ "$(q +time=1 +short router.lan A | grep -c "^$LAN4\$")" != 1 ]; do
		i=$((i + 1))
		sleep 0.25
	done
	check "serving again after the daemon restart, with nobody asking it to" "$(first router.lan A)" "$LAN4"
	echo "  back $(($(now_ms) - t0)) ms after the daemon was started"
	wait_api

	echo "--- plugin switched off"
	api POST /api/plugins/dns_core/state '{"enabled":false}' >/dev/null
	sleep 1
	check "plugin off: sockets closed" "$(ss -Hlntu 'sport = :53' | grep -c .)" 0
fi

tail -5 "$OUT/fakedns.err" 2>/dev/null | cut -c1-200
api GET '/api/plugins/dns_core/logs?level=warn&limit=20' | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
for e in (d.get("entries") or d.get("logs") or [])[:20]:
    print("  log", e.get("level"), str(e.get("message"))[:200])
'
