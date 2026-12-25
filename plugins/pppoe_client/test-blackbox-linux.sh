#!/usr/bin/env sh
set -eu

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
PLUGIN_DIR="$ROOT_DIR/plugins/pppoe_client"

if [ "$(id -u)" != "0" ]; then
	echo "PPPoE blackbox test requires root" >&2
	exit 1
fi

: "${VEER_PPPOE_BLACKBOX_SECONDS:=8}"
: "${VEER_PPPOE_BLACKBOX_PARALLEL:=1}"
: "${VEER_PPPOE_BLACKBOX_PORT:=0}"
: "${VEER_PPPOE_BLACKBOX_TOKEN:=pppoe-blackbox-token}"
: "${VEER_PPPOE_BLACKBOX_CAPTURE:=0}"
: "${VEER_PPPOE_BLACKBOX_SETTLE_SECONDS:=0}"
: "${VEER_PPPOE_BLACKBOX_RUN_IPERF:=1}"
: "${VEER_PPPOE_BLACKBOX_TEST_IPV6:=0}"
: "${VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE:=0}"
: "${VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL:=0}"
: "${VEER_PPPOE_BLACKBOX_CAPTURE_SNAPLEN:=0}"
: "${VEER_PPPOE_BLACKBOX_SYSTEMD:=auto}"
: "${VEER_PPPOE_BLACKBOX_DECAP_MODE:=auto}"
: "${VEER_PPPOE_BLACKBOX_LAN_TRAFFIC:=1}"
: "${VEER_PPPOE_BLACKBOX_FLOW_CACHE:=0}"
# The firewall plugin on the Ethernet interface the session runs over, bound
# before the first dial: the session comes up through it, its policy filters
# TCP inside the session, LAN traffic passes, keepalives and a redial work.
: "${VEER_PPPOE_BLACKBOX_FIREWALL:=0}"
# Steady state: with STEADY_SECONDS > 0 the WAN profile also carries what a
# router installs on its PPPoE boundary (default routes, IPv6 routes with
# metric 0 and a link scope, policy rules, a permanent IPv6 neighbour), the
# PPPoE profile a password and a 2 s keepalive, and once the session and the
# LAN are up an idle window of that many seconds must not write a network
# transaction or the stored password, and must stay under the CPU and disk
# write limits (Veer and its plugin worker processes together).
: "${VEER_PPPOE_BLACKBOX_STEADY_SECONDS:=0}"
: "${VEER_PPPOE_BLACKBOX_STEADY_MAX_CPU_PCT:=2}"
: "${VEER_PPPOE_BLACKBOX_STEADY_MAX_WRITE_KBPS:=16}"

missing=
for tool in ip tc clang pppd pppoe-server curl sed grep timeout ss ethtool pkill; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		missing="${missing:+$missing }$tool"
	fi
done
if [ "$VEER_PPPOE_BLACKBOX_RUN_IPERF" = "1" ] && ! command -v iperf3 >/dev/null 2>&1; then
	missing="${missing:+$missing }iperf3"
fi
if [ "$VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL" = "1" ] && ! command -v python3 >/dev/null 2>&1; then
	echo "python3 is required to send forged PADTs in the auto-redial test" >&2
	exit 1
fi
if { [ "$VEER_PPPOE_BLACKBOX_LAN_TRAFFIC" = "1" ] || [ "$VEER_PPPOE_BLACKBOX_FIREWALL" = "1" ]; } && ! command -v python3 >/dev/null 2>&1; then
	echo "python3 is required for the LAN's DHCP client and the firewall probes" >&2
	exit 1
fi
if [ "$VEER_PPPOE_BLACKBOX_CAPTURE" = "1" ] && ! command -v tcpdump >/dev/null 2>&1; then
	missing="${missing:+$missing }tcpdump"
fi
if [ -n "$missing" ]; then
	echo "PPPoE blackbox test requires: $missing" >&2
	exit 1
fi

case "$VEER_PPPOE_BLACKBOX_SECONDS" in
	''|*[!0-9]*|0)
		echo "VEER_PPPOE_BLACKBOX_SECONDS must be a positive integer" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_PARALLEL" in
	''|*[!0-9]*|0)
		echo "VEER_PPPOE_BLACKBOX_PARALLEL must be a positive integer" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_RUN_IPERF" in
	0|1) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_RUN_IPERF must be 0 or 1" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_TEST_IPV6" in
	0|1) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_TEST_IPV6 must be 0 or 1" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE" in
	0|1) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE must be 0 or 1" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL" in
	0|1) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL must be 0 or 1" >&2
		exit 1
		;;
esac
if [ "$VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE" = "1" ] && [ "$VEER_PPPOE_BLACKBOX_RUN_IPERF" = "1" ]; then
	echo "timer-fence and iperf are separate tests; set VEER_PPPOE_BLACKBOX_RUN_IPERF=0" >&2
	exit 1
fi
if [ "$VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL" = "1" ]; then
	if [ "$VEER_PPPOE_BLACKBOX_RUN_IPERF" = "1" ] || [ "$VEER_PPPOE_BLACKBOX_TEST_IPV6" = "1" ] || [ "$VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE" = "1" ]; then
		echo "auto-redial is a separate IPv4 test; disable iperf, IPv6, and timer-fence" >&2
		exit 1
	fi
fi
case "$VEER_PPPOE_BLACKBOX_CAPTURE_SNAPLEN" in
	''|*[!0-9]*)
		echo "VEER_PPPOE_BLACKBOX_CAPTURE_SNAPLEN must be a non-negative integer" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_SYSTEMD" in
	auto|0|1) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_SYSTEMD must be auto, 0, or 1" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_DECAP_MODE" in
	auto|manual) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_DECAP_MODE must be auto or manual" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_LAN_TRAFFIC" in
	0|1) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_LAN_TRAFFIC must be 0 or 1" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_FLOW_CACHE" in
	0|1) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_FLOW_CACHE must be 0 or 1" >&2
		exit 1
		;;
esac
case "$VEER_PPPOE_BLACKBOX_FIREWALL" in
	0|1) ;;
	*)
		echo "VEER_PPPOE_BLACKBOX_FIREWALL must be 0 or 1" >&2
		exit 1
		;;
esac
if [ "$VEER_PPPOE_BLACKBOX_FIREWALL" = "1" ]; then
	if [ "$VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE" = "1" ] || [ "$VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL" = "1" ] || [ "$VEER_PPPOE_BLACKBOX_STEADY_SECONDS" != "0" ]; then
		echo "the firewall is a separate test; disable timer-fence, auto-redial and the steady-state check" >&2
		exit 1
	fi
fi
case "$VEER_PPPOE_BLACKBOX_STEADY_SECONDS" in
	''|*[!0-9]*)
		echo "VEER_PPPOE_BLACKBOX_STEADY_SECONDS must be a non-negative integer" >&2
		exit 1
		;;
esac
if [ "$VEER_PPPOE_BLACKBOX_STEADY_SECONDS" != "0" ]; then
	if ! command -v python3 >/dev/null 2>&1; then
		echo "the steady-state check needs python3" >&2
		exit 1
	fi
	if [ "$VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE" = "1" ] || [ "$VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL" = "1" ]; then
		echo "the steady-state check is a separate test; disable timer-fence and auto-redial" >&2
		exit 1
	fi
fi
if [ "$VEER_PPPOE_BLACKBOX_FLOW_CACHE" = "1" ] && { [ "$VEER_PPPOE_BLACKBOX_LAN_TRAFFIC" != "1" ] || [ "$VEER_PPPOE_BLACKBOX_RUN_IPERF" != "1" ]; }; then
	echo "VEER_PPPOE_BLACKBOX_FLOW_CACHE=1 needs VEER_PPPOE_BLACKBOX_LAN_TRAFFIC=1 and VEER_PPPOE_BLACKBOX_RUN_IPERF=1: only forwarded LAN traffic uses the flow cache" >&2
	exit 1
fi

if [ "$VEER_PPPOE_BLACKBOX_PORT" = "0" ]; then
	VEER_PPPOE_BLACKBOX_PORT=$((18080 + ($$ % 1000)))
fi

suffix=$$
server_ns="fwpppsrv$suffix"
wan_host="wanbb0$suffix"
wan_peer="wanbb1$suffix"
local_if="veerl${suffix}"
local_if=$(printf '%.15s' "$local_if")
pipeline_if="veerp${suffix}"
pipeline_if=$(printf '%.15s' "$pipeline_if")
lan_host="lanbb0${suffix}"
lan_host=$(printf '%.15s' "$lan_host")
lan_peer="lanbb1${suffix}"
lan_peer=$(printf '%.15s' "$lan_peer")
lan_bridge="brbb${suffix}"
lan_bridge=$(printf '%.15s' "$lan_bridge")
client_ns="fwpppcli$suffix"
ip_forward_restore=
work_dir=$(mktemp -d "${TMPDIR:-/tmp}/veer-pppoe-blackbox.XXXXXX")
veer_pid=
veer_unit=
pppoe_pid=
iperf_pid=
sampler_pid=
listener_pid=
capture_pid=
capture_local_pid=
capture_pipeline_pid=
capture_server_pid=
capture_file=

cleanup() {
	set +e
	if [ -n "$iperf_pid" ]; then kill "$iperf_pid" 2>/dev/null || true; fi
	if [ -n "$sampler_pid" ]; then kill "$sampler_pid" 2>/dev/null || true; fi
	if [ -n "$listener_pid" ]; then kill "$listener_pid" 2>/dev/null || true; fi
	if [ -n "$capture_pid" ]; then kill "$capture_pid" 2>/dev/null || true; fi
	if [ -n "$capture_local_pid" ]; then kill "$capture_local_pid" 2>/dev/null || true; fi
	if [ -n "$capture_pipeline_pid" ]; then kill "$capture_pipeline_pid" 2>/dev/null || true; fi
	if [ -n "$capture_server_pid" ]; then kill "$capture_server_pid" 2>/dev/null || true; fi
	if [ -n "$veer_unit" ]; then
		systemctl stop "$veer_unit" >/dev/null 2>&1 || true
		systemctl reset-failed "$veer_unit" >/dev/null 2>&1 || true
		veer_pid=
	fi
	if [ -n "$veer_pid" ]; then kill "$veer_pid" 2>/dev/null || true; fi
	if [ -n "$pppoe_pid" ]; then kill "$pppoe_pid" 2>/dev/null || true; fi
	if [ -f "$work_dir/pppoe-server.pid" ]; then kill "$(cat "$work_dir/pppoe-server.pid")" 2>/dev/null || true; fi
	pkill -f "[p]ppoe-server .*${wan_peer}" 2>/dev/null || true
	ip netns pids "$server_ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
	ip netns del "$server_ns" 2>/dev/null || true
	ip netns pids "$client_ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
	ip netns del "$client_ns" 2>/dev/null || true
	if [ -n "$ip_forward_restore" ]; then sysctl -qw "net.ipv4.ip_forward=$ip_forward_restore" 2>/dev/null || true; fi
	ip link del "$local_if" 2>/dev/null || true
	ip link del "$pipeline_if" 2>/dev/null || true
	ip link del "$lan_bridge" 2>/dev/null || true
	ip link del "$lan_host" 2>/dev/null || true
	ip link del "$wan_host" 2>/dev/null || true
	if [ "${VEER_PPPOE_BLACKBOX_KEEP_WORKDIR:-0}" = "1" ]; then
		echo "keeping PPPoE blackbox work dir: $work_dir" >&2
	else
		rm -rf "$work_dir"
	fi
}
trap cleanup EXIT INT TERM

use_systemd_veer() {
	case "$VEER_PPPOE_BLACKBOX_SYSTEMD" in
		0) return 1 ;;
		1)
			command -v systemd-run >/dev/null 2>&1 && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]
			return
			;;
	esac
	command -v systemd-run >/dev/null 2>&1 &&
		command -v systemctl >/dev/null 2>&1 &&
		[ -d /run/systemd/system ] &&
		systemctl show-environment >/dev/null 2>&1
}

copy_plugin() {
	mkdir -p "$work_dir/plugins"
	rm -rf "$work_dir/plugins/pppoe_client"
	rm -rf "$work_dir/plugins/wan_core"
	rm -rf "$work_dir/plugins/lan_core"
	cp -R "$PLUGIN_DIR" "$work_dir/plugins/pppoe_client"
	cp -R "$ROOT_DIR/plugins/wan_core" "$work_dir/plugins/wan_core"
	cp -R "$ROOT_DIR/plugins/lan_core" "$work_dir/plugins/lan_core"
	if [ "$VEER_PPPOE_BLACKBOX_FIREWALL" = "1" ]; then
		cp -R "$ROOT_DIR/plugins/firewall" "$work_dir/plugins/firewall"
	fi
}

start_topology() {
	ip netns add "$server_ns"
	ip link add "$wan_host" type veth peer name "$wan_peer"
	ip link set "$wan_peer" netns "$server_ns"
	ip link set "$wan_host" up
	ip netns exec "$server_ns" ip link set lo up
	ip netns exec "$server_ns" ip link set "$wan_peer" up
	disable_offloads "$wan_host"
	ip netns exec "$server_ns" ethtool -K "$wan_peer" rx off tx off sg off tso off gso off gro off lro off >/dev/null 2>&1 || true
}

disable_offloads() {
	iface=$1
	ethtool -K "$iface" rx off tx off sg off tso off gso off gro off lro off >/dev/null 2>&1 || true
}

# Starts the access concentrator. A second one (test_automatic_redial) gets
# its own name and numbers its sessions from $1 + 1.
start_pppoe_server() {
	session_offset=${1:-0}
	ac_name=veer-test-ac
	if [ "$session_offset" != "0" ]; then ac_name="veer-test-ac-$session_offset"; fi
	rm -f "$work_dir/pppoe-server.pid"
	# A probe that fails after PADS without PADT (it missed PADS on a slow
	# runner) leaves the single session open until the server's LCP gives up:
	# about 30 s with pppd's default timers, about 6 s with these.
	cat >"$work_dir/pppoe-server-options" <<'EOF'
noauth
mtu 1492
mru 1492
lcp-echo-interval 2
lcp-echo-failure 30
lcp-restart 1
lcp-max-configure 5
nodefaultroute
noipdefault
ms-dns 192.0.2.53
ms-dns 192.0.2.54
debug
EOF
	ip netns exec "$server_ns" pppoe-server \
		-I "$wan_peer" \
		-L 8.8.8.8 \
		-R 198.18.0.2 \
		-N 1 \
		-o "$session_offset" \
		-C "$ac_name" \
		-O "$work_dir/pppoe-server-options" \
		-T 0 \
		-X "$work_dir/pppoe-server.pid" \
		>>"$work_dir/pppoe-server.log" 2>&1
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		if [ -s "$work_dir/pppoe-server.pid" ] && kill -0 "$(cat "$work_dir/pppoe-server.pid")" 2>/dev/null; then
			pppoe_pid=$(cat "$work_dir/pppoe-server.pid")
			return
		fi
		sleep 0.1
	done
	echo "pppoe-server did not start" >&2
	cat "$work_dir/pppoe-server.log" >&2
	exit 1
}

build_veer_binary() {
	if [ -n "${VEER_BINARY:-}" ]; then
		if [ ! -x "$VEER_BINARY" ]; then
			echo "VEER_BINARY must point to an executable veer binary" >&2
			exit 1
		fi
		return
	fi
	# The Rust daemon of this checkout (run scripts/build-all-ebpf.sh first
	# so it embeds the eBPF objects and the plugin worker).
	# shellcheck source=/dev/null
	. "$ROOT_DIR/scripts/rust-env.sh"
	(cd "$ROOT_DIR" && cargo build --locked --release -p veer)
	case "${CARGO_TARGET_DIR:-}" in
		'') target_dir=$ROOT_DIR/target ;;
		/*) target_dir=$CARGO_TARGET_DIR ;;
		*) target_dir=$ROOT_DIR/$CARGO_TARGET_DIR ;;
	esac
	cp "$target_dir/release/veer" "$work_dir/veer"
	VEER_BINARY="$work_dir/veer"
}

start_veer() {
	flow_cache_json=false
	if [ "$VEER_PPPOE_BLACKBOX_FLOW_CACHE" = "1" ]; then flow_cache_json=true; fi
	cat >"$work_dir/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": $VEER_PPPOE_BLACKBOX_PORT,
  "web_token": "$VEER_PPPOE_BLACKBOX_TOKEN",
  "plugins_enabled": true,
  "plugins_dataplane_enabled": true,
  "plugins_dir": "$work_dir/plugins",
  "kernel_tc_flow_cache": $flow_cache_json,
  "default_engine": "auto"
}
EOF
	if use_systemd_veer; then
		veer_unit="veer-pppoe-blackbox-$suffix.service"
		# Positional parameters are intentionally expanded by the child shell.
		# shellcheck disable=SC2016
		if ! systemd-run \
			--unit="$veer_unit" \
			--property=Delegate=yes \
			--property=KillMode=control-group \
			--property=TimeoutStopSec=5s \
			--service-type=exec \
			--collect \
			--quiet \
			/bin/sh -c 'cd "$1" && exec "$2" -config "$3" >"$4" 2>&1' \
			veer-pppoe-blackbox "$work_dir" "$VEER_BINARY" "$work_dir/config.json" "$work_dir/veer.log"; then
			echo "failed to start Veer in an isolated transient systemd service" >&2
			exit 1
		fi
		for _ in 1 2 3 4 5 6 7 8 9 10; do
			veer_pid=$(systemctl show -p MainPID --value "$veer_unit" 2>/dev/null || true)
			case "$veer_pid" in
				''|0|*[!0-9]*) sleep 0.1 ;;
				*) break ;;
			esac
		done
		case "$veer_pid" in
			''|0|*[!0-9]*)
				echo "transient Veer service did not publish a main PID" >&2
				systemctl status "$veer_unit" --no-pager >&2 || true
				exit 1
				;;
		esac
	else
		(
			cd "$work_dir"
			exec "$VEER_BINARY" -config "$work_dir/config.json" >"$work_dir/veer.log" 2>&1
		) &
		veer_pid=$!
	fi
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do
		if ! kill -0 "$veer_pid" 2>/dev/null; then
			echo "veer exited before API became ready" >&2
			cat "$work_dir/veer.log" >&2
			exit 1
		fi
		if curl -fsS -H "Authorization: Bearer $VEER_PPPOE_BLACKBOX_TOKEN" "http://127.0.0.1:$VEER_PPPOE_BLACKBOX_PORT/api/plugins" >/dev/null 2>&1; then
			return
		fi
		sleep 0.2
	done
	echo "veer API did not become ready" >&2
	cat "$work_dir/veer.log" >&2
	exit 1
}

api_post_plugin_action() {
	api_plugin=$1
	api_action=$2
	api_payload=$3
	api_response="$work_dir/$api_plugin-$api_action-response.json"
	api_status=0
	curl -sS --fail-with-body --max-time 120 -o "$api_response" \
		-H "Authorization: Bearer $VEER_PPPOE_BLACKBOX_TOKEN" \
		-H "Content-Type: application/json" \
		-d "{\"payload\":$api_payload}" \
		"http://127.0.0.1:$VEER_PPPOE_BLACKBOX_PORT/api/plugins/$api_plugin/actions/$api_action" || api_status=$?
	cat "$api_response"
	if [ "$api_status" -ne 0 ]; then
		printf 'plugin action failed: %s/%s\n' "$api_plugin" "$api_action" >&2
		cat "$api_response" >&2
	fi
	return "$api_status"
}

api_post_action() {
	api_post_plugin_action pppoe_client "$1" "$2"
}

api_get_plugin_resource() {
	api_plugin=$1
	api_resource=$2
	api_key=$3
	curl -sS --fail-with-body \
		-H "Authorization: Bearer $VEER_PPPOE_BLACKBOX_TOKEN" \
		"http://127.0.0.1:$VEER_PPPOE_BLACKBOX_PORT/api/plugins/$api_plugin/resources/$api_resource/$api_key"
}

api_get_resource() {
	api_resource=$1
	api_key=$2
	api_get_plugin_resource pppoe_client "$api_resource" "$api_key"
}

# Veer attaches its TC programs through tcx on Linux 6.6 and later, where
# `tc filter` does not list them; the kernel runtime view names each
# interface it attached to.
assert_tc_program_attached() {
	if tc filter show dev "$1" ingress | grep -q bpf; then
		return 0
	fi
	curl -sS --fail-with-body \
		-H "Authorization: Bearer $VEER_PPPOE_BLACKBOX_TOKEN" \
		"http://127.0.0.1:$VEER_PPPOE_BLACKBOX_PORT/api/kernel/runtime" >"$work_dir/kernel-runtime.json"
	if grep -q '"attachment_api":"tcx"' "$work_dir/kernel-runtime.json" &&
		grep -Eq "(\"attachment_summary\":\"|, )$1\\(" "$work_dir/kernel-runtime.json"; then
		return 0
	fi
	echo "no TC program attached to $1 ingress" >&2
	cat "$work_dir/kernel-runtime.json" >&2
	exit 1
}

# Whether an XDP program runs in the driver of interface $1 (ip says
# xdpgeneric for one that does not).
has_native_xdp() {
	ip link show dev "$1" | head -n 1 | grep -q ' xdp '
}

assert_gro_enabled() {
	if ! ethtool -k "$1" | grep -q '^generic-receive-offload: on'; then
		echo "expected GRO to remain enabled on $1" >&2
		ethtool -k "$1" >&2 || true
		exit 1
	fi
}

json_string() {
	printf '"%s"' "$(printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g')"
}

session_is_up() {
	grep -q '"tunnel_installed":true' "$1" && grep -q '"up":true' "$1"
}

# Says whether Veer still runs, for failures where its API stopped answering.
report_veer_process() {
	if [ -n "$veer_pid" ] && kill -0 "$veer_pid" 2>/dev/null; then
		echo "Veer (pid $veer_pid) is still running" >&2
	else
		echo "Veer (pid ${veer_pid:-unknown}) is not running" >&2
	fi
	if [ -n "$veer_unit" ]; then
		systemctl status "$veer_unit" --no-pager -l 2>&1 | head -n 20 >&2 || true
	fi
}

wait_for_session_up() {
	: >"$work_dir/session-wait.err"
	for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
		if api_get_resource sessions last >"$work_dir/session.json" 2>>"$work_dir/session-wait.err"; then
			if session_is_up "$work_dir/session.json"; then
				return
			fi
		fi
		sleep 0.2
	done
	echo "PPPoE session did not become usable" >&2
	cat "$work_dir/session.json" 2>/dev/null >&2 || true
	if [ -s "$work_dir/session-wait.err" ]; then
		echo "failed session reads:" >&2
		sort "$work_dir/session-wait.err" | uniq -c >&2
	fi
	report_veer_process
	cat "$work_dir/veer.log" >&2
	exit 1
}

wait_for_session_disconnected() {
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if api_get_resource sessions last >"$work_dir/session-disconnect.json" 2>/dev/null; then
			if grep -q '"phase":"disconnected"' "$work_dir/session-disconnect.json" && grep -q '"padt_sent":true' "$work_dir/session-disconnect.json"; then
				return
			fi
		fi
		sleep 0.2
	done
	echo "PPPoE session did not report disconnected state" >&2
	cat "$work_dir/session-disconnect.json" 2>/dev/null >&2 || true
	cat "$work_dir/veer.log" >&2
	exit 1
}

# Waits for the server to drop the session: at once after PADT, or when its
# LCP gives up (start_pppoe_server) if the client could not send one.
wait_for_server_session_release() {
	release_tries=0
	while [ "$release_tries" -lt 60 ]; do
		if ! ip netns exec "$server_ns" ip -o link show 2>/dev/null | grep -Eq 'ppp[0-9]+:'; then
			return
		fi
		release_tries=$((release_tries + 1))
		sleep 0.25
	done
	echo "PPPoE server did not release the previous session within 15 s" >&2
	ip netns exec "$server_ns" ip -d link show >&2 || true
	dump_dataplane_state
	exit 1
}

# Dials with $payload, saving the reply as $work_dir/$1.json. One probe gives
# discovery, LCP and auth only timeout_ms, which a slow runner can miss; a
# failed probe sends PADT, so let the single-session server go and dial again.
post_traffic_probe() {
	probe_name=$1
	for attempt in 1 2 3 4 5; do
		if api_post_action traffic_probe "$payload" >"$work_dir/$probe_name-$attempt.json" 2>"$work_dir/$probe_name-$attempt.err"; then
			cp "$work_dir/$probe_name-$attempt.json" "$work_dir/$probe_name.json"
			return
		fi
		printf 'traffic probe attempt %s failed: %s\n' "$attempt" \
			"$(grep -o '"last_error":"[^"]*"' "$work_dir/$probe_name-$attempt.json" | head -n 1)" >&2
		wait_for_server_session_release
		sleep 1
	done
	stop_capture
	for result in "$work_dir/$probe_name"-*.json "$work_dir/$probe_name"-*.err; do
		cat "$result" >&2 || true
	done
	dump_dataplane_state
	exit 1
}

session_generation() {
	sed -n 's/.*"session_generation":"\([^"]*\)".*/\1/p' "$1" | head -n 1
}

now_ms() {
	date +%s%3N
}

# The AC ends the session: its pppd sends LCP Terminate-Request and its
# relay a PADT. The same AC answers the redial.
end_server_session() {
	ip netns exec "$server_ns" pkill -TERM -x pppd
}

# The AC loses the session without a word (a BRAS that restarts): the
# link drops everything while the session's processes go, so neither their
# Terminate-Request nor the PADT pppoe-server sends when its pppd exits
# reaches the client. The same AC answers the redial.
drop_server_session() {
	ip netns exec "$server_ns" tc qdisc add dev "$wan_peer" clsact &&
		ip netns exec "$server_ns" tc filter add dev "$wan_peer" ingress matchall action drop &&
		ip netns exec "$server_ns" tc filter add dev "$wan_peer" egress matchall action drop || return 1
	ip netns exec "$server_ns" pkill -KILL -x pppoe || true
	ip netns exec "$server_ns" pkill -KILL -x pppd || true
	sleep 2
	ip netns exec "$server_ns" tc qdisc del dev "$wan_peer" clsact
}

# The AC goes away without a word and another one, with its own MAC and
# session numbers, answers the redial, as when PADI reaches another BRAS.
replace_access_concentrator() {
	# Silent: a PADT pppoe-server might still send for its dying pppd is dropped.
	ip netns exec "$server_ns" tc qdisc add dev "$wan_peer" clsact &&
		ip netns exec "$server_ns" tc filter add dev "$wan_peer" egress matchall action drop || return 1
	ip netns pids "$server_ns" | xargs -r kill -KILL 2>/dev/null || true
	pppoe_pid=
	wait_for_server_session_release
	ip netns exec "$server_ns" tc qdisc del dev "$wan_peer" clsact
	new_ac_mac=02:00:00:ac:00:02
	if ! ip netns exec "$server_ns" ip link set dev "$wan_peer" address "$new_ac_mac" 2>/dev/null; then
		ip netns exec "$server_ns" ip link set dev "$wan_peer" down &&
			ip netns exec "$server_ns" ip link set dev "$wan_peer" address "$new_ac_mac" &&
			ip netns exec "$server_ns" ip link set dev "$wan_peer" up || return 1
	fi
	start_pppoe_server 32
}

# Ends the session with $1 and waits until keepalive failure has redialed a
# new session that carries traffic both ways through the AC that answered.
# PADT frames the client must not act on: from another MAC, and for
# another session. The tunnel counts only its own session's PADT.
send_forged_padt() {
	ip netns exec "$server_ns" python3 - "$wan_peer" "$1" "$(cat "/sys/class/net/$wan_host/address")" "$2" <<'EOF'
import socket, struct, sys
ifname, src, dst, session_id = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
mac = lambda text: bytes.fromhex(text.replace(":", ""))
frame = mac(dst) + mac(src) + struct.pack("!HBBHH", 0x8863, 0x11, 0xa7, session_id, 0)
sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
sock.bind((ifname, 0))
sock.send(frame + bytes(60 - len(frame)))
EOF
}

test_forged_padt_is_ignored() {
	api_get_resource sessions last >"$work_dir/session-before-forged-padt.json"
	previous_generation=$(session_generation "$work_dir/session-before-forged-padt.json")
	session_id=$(sed -n 's/.*"session_id":\([0-9][0-9]*\).*/\1/p' "$work_dir/session-before-forged-padt.json" | head -n 1)
	ac_mac=$(ip netns exec "$server_ns" cat "/sys/class/net/$wan_peer/address")
	send_forged_padt 02:00:00:00:66:66 "$session_id"
	send_forged_padt "$ac_mac" "$((session_id + 1))"
	# A counted PADT wakes the plugin through the session_end ring at once;
	# give a wrongly counted one time to act.
	sleep 5
	api_get_resource sessions last >"$work_dir/session-after-forged-padt.json"
	if [ "$(session_generation "$work_dir/session-after-forged-padt.json")" != "$previous_generation" ] ||
		! session_is_up "$work_dir/session-after-forged-padt.json"; then
		echo "a forged PADT (other sender or other session) ended the PPPoE session" >&2
		cat "$work_dir/session-after-forged-padt.json" >&2
		dump_dataplane_state
		exit 1
	fi
	ping -I "$local_if" -c 2 -W 2 8.8.8.8
	echo "forged PADTs ignored"
}

# $1 ends the session; $2 is the redial trigger it must cause: "ac_" when the
# AC said so (PADT or Terminate-Request), "keepalive" when it fell silent.
test_automatic_redial_after() {
	redial_case=$1
	want_trigger=$2
	api_get_resource sessions last >"$work_dir/session-before-$redial_case.json"
	previous_generation=$(session_generation "$work_dir/session-before-$redial_case.json")
	if [ -z "$previous_generation" ]; then
		echo "PPPoE session has no generation before automatic redial ($redial_case)" >&2
		dump_dataplane_state
		exit 1
	fi
	event_at=$(now_ms)
	if ! "$redial_case"; then
		echo "failed to end the PPPoE session for automatic redial ($redial_case)" >&2
		dump_dataplane_state
		exit 1
	fi
	ac_mac=$(ip netns exec "$server_ns" cat "/sys/class/net/$wan_peer/address")

	attempt=0
	while [ "$attempt" -lt 120 ]; do
		attempt=$((attempt + 1))
		if api_get_resource sessions last >"$work_dir/session-auto-redial.json" 2>/dev/null; then
			generation=$(session_generation "$work_dir/session-auto-redial.json")
			if [ -n "$generation" ] && [ "$generation" != "$previous_generation" ] && session_is_up "$work_dir/session-auto-redial.json" &&
				api_get_resource sessions redial_last >"$work_dir/auto-redial-status.json" 2>/dev/null &&
				grep -q '"phase":"redial_ok"' "$work_dir/auto-redial-status.json"; then
				session_at=$(now_ms)
				cp "$work_dir/session-auto-redial.json" "$work_dir/session.json"
				trigger=$(sed -n 's/.*"trigger":"\([^"]*\)".*/\1/p' "$work_dir/auto-redial-status.json" | head -n 1)
				case "$trigger" in
					"$want_trigger"*) ;;
					*)
						echo "PPPoE automatic redial ($redial_case) was triggered by '$trigger', want $want_trigger*" >&2
						cat "$work_dir/auto-redial-status.json" >&2
						dump_dataplane_state
						exit 1
						;;
				esac
				api_get_resource tunnel_configs active >"$work_dir/tunnel-config-$redial_case.json" || true
				if ! grep -q "\"ac_mac\":\"$ac_mac\"" "$work_dir/session.json" ||
					! grep -q "\"wan_dst_mac\":\"$ac_mac\"" "$work_dir/tunnel-config-$redial_case.json"; then
					echo "PPPoE automatic redial ($redial_case) did not tunnel to the AC that answered ($ac_mac)" >&2
					cat "$work_dir/tunnel-config-$redial_case.json" >&2 || true
				fi
				start_capture "$work_dir/wan-redial-$redial_case.pcap"
				if ping -I "$local_if" -c 3 -W 2 8.8.8.8 && ping -I "$local_if" -c 2 -W 2 -s 1400 8.8.8.8; then
					stop_capture
					echo "redial $redial_case: trigger $trigger, new session $((session_at - event_at)) ms after the event"
					return
				fi
				stop_capture
				echo "PPPoE automatic redial ($redial_case) established a session that does not carry traffic" >&2
				dump_dataplane_state
				exit 1
			fi
		fi
		sleep 0.25
	done
	echo "PPPoE automatic redial ($redial_case) did not establish a new usable session" >&2
	dump_dataplane_state
	exit 1
}

test_automatic_redial() {
	test_forged_padt_is_ignored
	test_automatic_redial_after end_server_session ac_
	test_automatic_redial_after drop_server_session keepalive
	test_automatic_redial_after replace_access_concentrator keepalive
}

dump_dataplane_state() {
	set +e
	report_veer_process
	api_post_action debug_stats '{}' >"$work_dir/debug-stats-action.json" 2>&1
	api_get_resource sessions debug_stats >"$work_dir/debug-stats.json" 2>&1
	{
		echo '=== links ==='
		ip -s -s -d link show dev "$local_if"
		ip -s -s -d link show dev "$pipeline_if"
		ip -s -s -d link show dev "$wan_host"
		echo '=== server links ==='
		ip netns exec "$server_ns" ip -s -s -d link show
		echo '=== routes ==='
		ip -4 route show dev "$local_if"
		echo '=== segmented pipeline ingress ==='
		tc -s filter show dev "$pipeline_if" ingress
		echo '=== wan ingress ==='
		tc -s filter show dev "$wan_host" ingress
		echo '=== session ==='
		cat "$work_dir/session.json"
		echo '=== tunnel stats ==='
		cat "$work_dir/debug-stats.json"
		for pcap in "$work_dir"/wan-*.pcap; do
			if [ ! -s "$pcap" ]; then continue; fi
			echo "=== captured WAN traffic: $(basename "$pcap") ==="
			tcpdump -nn -e -vv -r "$pcap"
		done
		echo '=== veer log ==='
		tail -200 "$work_dir/veer.log"
	} >"$work_dir/dataplane-state.log" 2>&1
	cat "$work_dir/dataplane-state.log" >&2
	set -e
}

start_capture() {
	if [ "$VEER_PPPOE_BLACKBOX_CAPTURE" != "1" ]; then return; fi
	capture_file=$1
	tcpdump -U -i "$wan_host" -s "$VEER_PPPOE_BLACKBOX_CAPTURE_SNAPLEN" -w "$capture_file" >/dev/null 2>&1 &
	capture_pid=$!
	tcpdump -U -i "$local_if" -s "$VEER_PPPOE_BLACKBOX_CAPTURE_SNAPLEN" -w "${capture_file%.pcap}-local.pcap" >/dev/null 2>&1 &
	capture_local_pid=$!
	tcpdump -U -i "$pipeline_if" -s "$VEER_PPPOE_BLACKBOX_CAPTURE_SNAPLEN" -w "${capture_file%.pcap}-pipeline.pcap" >/dev/null 2>&1 &
	capture_pipeline_pid=$!
	server_capture_if=$(ip netns exec "$server_ns" ip -o link show | sed -n 's/^[0-9][0-9]*: \(ppp[0-9][0-9]*\):.*/\1/p' | head -n 1)
	if [ -n "$server_capture_if" ]; then
		ip netns exec "$server_ns" tcpdump -U -i "$server_capture_if" -s "$VEER_PPPOE_BLACKBOX_CAPTURE_SNAPLEN" -w "${capture_file%.pcap}-server-ppp.pcap" >/dev/null 2>&1 &
		capture_server_pid=$!
	fi
	sleep 0.3
}

stop_capture() {
	if [ -z "$capture_pid$capture_local_pid$capture_pipeline_pid$capture_server_pid" ]; then return; fi
	for pid in "$capture_pid" "$capture_local_pid" "$capture_pipeline_pid" "$capture_server_pid"; do
		if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; fi
	done
	for pid in "$capture_pid" "$capture_local_pid" "$capture_pipeline_pid" "$capture_server_pid"; do
		if [ -n "$pid" ]; then wait "$pid" 2>/dev/null || true; fi
	done
	capture_pid=
	capture_local_pid=
	capture_pipeline_pid=
	capture_server_pid=
}

fetch_kernel_runtime() {
	curl -sS --fail-with-body \
		-H "Authorization: Bearer $VEER_PPPOE_BLACKBOX_TOKEN" \
		"http://127.0.0.1:$VEER_PPPOE_BLACKBOX_PORT/api/kernel/runtime" >"$1"
}

# Runs iperf3 from the LAN host through egress NAT and the PPPoE WAN, in
# the given direction, and checks the server saw the WAN address.
lan_iperf() {
	direction=$1
	lan_iperf_port=$((57000 + ($$ % 1000)))
	if [ "$direction" = "download" ]; then
		lan_iperf_port=$((lan_iperf_port + 1))
		set -- -R
	else
		set --
	fi
	ip netns exec "$server_ns" iperf3 -s -B 8.8.8.8 -p "$lan_iperf_port" --one-off >"$work_dir/lan-iperf-$direction-server.log" 2>&1 &
	iperf_pid=$!
	sleep 0.3
	if ! timeout "$((VEER_PPPOE_BLACKBOX_SECONDS + 15))" ip netns exec "$client_ns" iperf3 -c 8.8.8.8 -p "$lan_iperf_port" --connect-timeout 3000 -t "$VEER_PPPOE_BLACKBOX_SECONDS" -P "$VEER_PPPOE_BLACKBOX_PARALLEL" "$@" >"$work_dir/lan-iperf-$direction-client.log" 2>&1; then
		dump_dataplane_state
		cat "$work_dir/lan-iperf-$direction-client.log" >&2 || true
		cat "$work_dir/lan-iperf-$direction-server.log" >&2 || true
		kill "$iperf_pid" 2>/dev/null || true
		iperf_pid=
		exit 1
	fi
	echo "LAN $direction through egress NAT:"
	cat "$work_dir/lan-iperf-$direction-client.log"
	if [ "$VEER_PPPOE_BLACKBOX_PARALLEL" -gt 1 ]; then
		zero_intervals=$(grep -Ec '^\[SUM\].*0\.00 Bytes[[:space:]]+0\.00 bits/sec' "$work_dir/lan-iperf-$direction-client.log" || true)
	else
		zero_intervals=$(grep -Ec '^\[[[:space:]]*[0-9]+\].*0\.00 Bytes[[:space:]]+0\.00 bits/sec' "$work_dir/lan-iperf-$direction-client.log" || true)
	fi
	if [ "$zero_intervals" -gt 1 ]; then
		dump_dataplane_state
		echo "LAN $direction iperf3 observed $zero_intervals zero-throughput interval(s)" >&2
		exit 1
	fi
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if ! kill -0 "$iperf_pid" 2>/dev/null; then
			wait "$iperf_pid" || true
			iperf_pid=
			break
		fi
		sleep 0.2
	done
	if [ -n "$iperf_pid" ]; then
		cat "$work_dir/lan-iperf-$direction-server.log" >&2 || true
		kill "$iperf_pid" 2>/dev/null || true
		iperf_pid=
		echo "LAN $direction iperf3 server did not exit after client completed" >&2
		exit 1
	fi
	if ! grep -q 'Accepted connection from 198\.18\.0\.2' "$work_dir/lan-iperf-$direction-server.log"; then
		cat "$work_dir/lan-iperf-$direction-server.log" >&2
		echo "LAN $direction did not reach the server from the WAN address 198.18.0.2" >&2
		exit 1
	fi
}

# A lease for the LAN client from the running daemon, as a guest's DHCP
# client gets one: prints "address/prefix router dns[,dns...]" of the ACK.
# The replies are read below IP, where nothing expects the client to have an
# address yet.
lan_dhcp_lease() {
	ip netns exec "$client_ns" python3 - "$lan_peer" <<'EOF'
import os, socket, struct, sys, time

ifname = sys.argv[1]
mac = bytes.fromhex(open(f"/sys/class/net/{ifname}/address").read().strip().replace(":", ""))
xid = os.urandom(4)
out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
out.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
out.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifname.encode())
out.bind(("0.0.0.0", 68))
replies = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
replies.bind((ifname, 0x0800))


def send(kind, options=b""):
    head = struct.pack("!BBBB4sHH", 1, 1, 6, 0, xid, 0, 0x8000) + bytes(16) + mac + bytes(10 + 64 + 128)
    options = bytes([53, 1, kind, 55, 4, 1, 3, 6, 51]) + options + b"\xff"
    out.sendto(head + b"\x63\x82\x53\x63" + options, ("255.255.255.255", 67))


def wait(kind, seconds):
    deadline = time.monotonic() + seconds
    while (left := deadline - time.monotonic()) > 0:
        replies.settimeout(left)
        try:
            packet = replies.recv(2048)
        except TimeoutError:
            break
        udp = (packet[0] & 15) * 4
        if packet[9] != 17 or packet[udp:udp + 4] != b"\x00\x43\x00\x44":
            continue
        message = packet[udp + 8:]
        if message[0] != 2 or message[4:8] != xid or message[28:34] != mac:
            continue
        options, at = {}, 240
        while at < len(message) and message[at] != 255:
            if message[at] == 0:
                at += 1
                continue
            size = message[at + 1]
            options[message[at]] = message[at + 2:at + 2 + size]
            at += 2 + size
        if options.get(53) == bytes([kind]):
            return message[16:20], options
    return None


deadline = time.monotonic() + 20
while time.monotonic() < deadline:
    send(1)
    if (offer := wait(2, 2)) is None:
        continue
    address, options = offer
    send(3, b"\x32\x04" + address + b"\x36\x04" + options[54])
    if (ack := wait(5, 2)) is None:
        continue
    address, options = ack
    text = socket.inet_ntoa
    prefix = bin(int.from_bytes(options[1], "big")).count("1")
    servers = options.get(6, b"")
    print(f"{text(address)}/{prefix}", text(options[3][:4]), ",".join(text(servers[n:n + 4]) for n in range(0, len(servers), 4)))
    sys.exit(0)
sys.exit("no DHCPv4 lease within 20 s")
EOF
}

# The policy of the firewall test: TCP to the host's port $firewall_port only
# from the sources given (JSON strings of CIDRs, separated by spaces).
firewall_policy() {
	sources=
	for source in "$@"; do
		sources="$sources${sources:+,}{\"cidr\":\"$source\",\"action\":\"allow\"}"
	done
	firewall_put policies host "{\"name\":\"host\",\"protocol\":\"tcp\",\"ports\":[\"$firewall_port\"],\"default_action\":\"drop\",\"sources\":[$sources]}"
	firewall_apply
}

firewall_put() {
	firewall_url="http://127.0.0.1:$VEER_PPPOE_BLACKBOX_PORT/api/plugins/firewall/resources/$1"
	set -- "$2" "$3" -sS --max-time 30 -H "Authorization: Bearer $VEER_PPPOE_BLACKBOX_TOKEN" -H "Content-Type: application/json"
	record_key=$1
	record_data=$2
	shift 2
	if [ "$(curl "$@" -o "$work_dir/firewall-put.json" -w '%{http_code}' -X PUT -d "{\"data\":$record_data,\"enabled\":true}" "$firewall_url/$record_key")" = "404" ]; then
		curl "$@" --fail-with-body -o "$work_dir/firewall-put.json" -d "{\"key\":\"$record_key\",\"data\":$record_data,\"enabled\":true}" "$firewall_url"
	fi
	if ! grep -q "\"key\":\"$record_key\"" "$work_dir/firewall-put.json"; then
		echo "the firewall did not take $firewall_url/$record_key" >&2
		cat "$work_dir/firewall-put.json" >&2
		exit 1
	fi
}

# Apply as the page does it: check, accept its warnings, apply, confirm.
firewall_apply() {
	api_post_plugin_action firewall check '{}' >"$work_dir/firewall-check.json"
	warnings=$(sed -n 's/.*"token":"\([^"]*\)".*/\1/p' "$work_dir/firewall-check.json" | head -n 1)
	api_post_plugin_action firewall apply "{\"accept_warnings\":\"$warnings\"}" >"$work_dir/firewall-apply.json"
	api_post_plugin_action firewall confirm '{}' >"$work_dir/firewall-confirm.json"
}

start_firewall() {
	firewall_port=$((33000 + ($$ % 1000)))
	python3 - "$firewall_port" <<'EOF' &
import socket, sys
server = socket.create_server(("0.0.0.0", int(sys.argv[1])))
while True:
    conn, peer = server.accept()
    conn.sendall(peer[0].encode())
    conn.close()
EOF
	listener_pid=$!
	firewall_put settings default "{\"interfaces\":[$(json_string "$wan_host")],\"confirm_timeout_seconds\":60}"
	firewall_policy 8.8.8.8/32
	if ! has_native_xdp "$wan_host"; then
		echo "the firewall is not attached to $wan_host" >&2
		ip -details link show dev "$wan_host" >&2
		exit 1
	fi
	# A second address behind the server, which the policy does not allow.
	ip netns exec "$server_ns" ip address add 8.8.4.4/32 dev lo
}

# From the server, inside the session: a connection from each source to the
# host's port must be answered (1) or not (0). $1 says when; then 8.8.8.8's
# and 8.8.4.4's expectation.
assert_firewall_filters() {
	ip route replace 8.8.4.4/32 dev "$local_if" src 198.18.0.2
	for check in "8.8.8.8 $2" "8.8.4.4 $3"; do
		source=${check% *}
		seen=$(ip netns exec "$server_ns" python3 - "$source" "$firewall_port" <<'EOF'
import socket, sys
try:
    conn = socket.create_connection(("198.18.0.2", int(sys.argv[2])), timeout=2, source_address=(sys.argv[1], 0))
    print(conn.recv(64).decode())
except OSError:
    pass
EOF
)
		want=
		if [ "${check#* }" = "1" ]; then want=$source; fi
		if [ "$seen" != "$want" ]; then
			echo "$1: a TCP connection from $source inside the session: the host saw '$seen', want '$want'" >&2
			api_post_plugin_action firewall status '{}' >&2 || true
			dump_dataplane_state
			exit 1
		fi
	done
	echo "firewall $1: 8.8.8.8 allowed $2, 8.8.4.4 allowed $3"
}

# The keepalive's answers come back through the bound hook: it keeps
# succeeding, on the same session.
assert_firewall_keepalive() {
	api_get_resource sessions keepalive >"$work_dir/keepalive-before.json"
	before=$(sed -n 's/.*"updated_at":"\([^"]*\)".*/\1/p' "$work_dir/keepalive-before.json")
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		sleep 1
		api_get_resource sessions keepalive >"$work_dir/keepalive-after.json"
		after=$(sed -n 's/.*"updated_at":"\([^"]*\)".*/\1/p' "$work_dir/keepalive-after.json")
		if [ "$after" != "$before" ]; then break; fi
	done
	api_get_resource sessions last >"$work_dir/session-after-keepalive.json"
	if [ "$after" = "$before" ] || ! grep -q '"phase":"keepalive_ok"' "$work_dir/keepalive-after.json" ||
		! session_is_up "$work_dir/session-after-keepalive.json" ||
		[ "$(session_generation "$work_dir/session-after-keepalive.json")" != "$(session_generation "$work_dir/session.json")" ]; then
		echo "the session's keepalive does not work with the firewall bound" >&2
		cat "$work_dir/keepalive-after.json" "$work_dir/session-after-keepalive.json" >&2
		dump_dataplane_state
		exit 1
	fi
	echo "firewall: keepalive $before -> $after"
}

assert_firewall_counted() {
	api_post_plugin_action firewall status '{}' >"$work_dir/firewall-status.json"
	python3 - "$work_dir/firewall-status.json" <<'EOF'
import json, sys
counters = [policy["counters"] for policy in json.load(open(sys.argv[1]))["result"]["policies"]]
passed, dropped = (sum(entry[name] for entry in counters) for name in ("pass", "drop"))
print(f"firewall counters: {passed} passed, {dropped} dropped")
sys.exit(0 if passed and dropped else "the firewall counted no pass or no drop")
EOF
}

# Prints the packets the TC core has sent from fast-path records so far.
flow_cache_hits() {
	fetch_kernel_runtime "$work_dir/kernel-runtime-hits.json"
	hits=$(sed -n 's/.*"diag_flow_cache_hit":\([0-9]*\).*/\1/p' "$work_dir/kernel-runtime-hits.json")
	echo "${hits:-0}"
}

# Prints the packets received so far on interface $1.
rx_packets() {
	cat "/sys/class/net/$1/statistics/rx_packets"
}

# Prints, per key ifindex, the most IPv4 TCP flow entries seen holding a
# fast-path record in the samples, which are bpftool dumps of flows_v4. The
# record is the last 40 bytes of the 104-byte struct flow_value_v4 and is in
# use while its stamp, its first 4 bytes, is nonzero.
flow_cache_sample_summary() {
	python3 -c '
import json, sys
peak = {}
for line in open(sys.argv[1]):
    line = line.strip()
    if not line.startswith("["):
        continue
    counts = {}
    for item in json.loads(line):
        key = [int(b, 16) for b in item["key"]]
        value = [int(b, 16) for b in item["value"]]
        if len(key) != 20 or len(value) != 104:
            sys.exit("flows_v4 entry has a %d-byte key and a %d-byte value, want 20 and 104" % (len(key), len(value)))
        if key[16] != 6 or not any(value[64:68]):
            continue
        ifindex = key[0] | key[1] << 8 | key[2] << 16 | key[3] << 24
        counts[ifindex] = counts.get(ifindex, 0) + 1
    for ifindex, count in counts.items():
        peak[ifindex] = max(peak.get(ifindex, 0), count)
for ifindex in sorted(peak):
    print("%d=%d" % (ifindex, peak[ifindex]))
' "$1"
}

# Forwards LAN traffic through egress NAT over the PPPoE session. With the
# flow cache on, the core must record fast paths in the flow entries of the
# replies entering the local WAN boundary and of the LAN's packets, none for
# the interfaces the PPPoE hooks see, and send the download from them.
run_lan_traffic() {
	# A router forwards IPv4. Without it bpf_fib_lookup reports forwarding
	# disabled, and the dataplane falls back to redirect_neigh for every
	# packet: no fast path, so no flow cache.
	if [ "$(sysctl -n net.ipv4.ip_forward)" != "1" ]; then
		ip_forward_restore=$(sysctl -n net.ipv4.ip_forward)
		sysctl -qw net.ipv4.ip_forward=1
	fi
	ip netns add "$client_ns"
	ip link set "$lan_peer" netns "$client_ns"
	ip netns exec "$client_ns" ip link set lo up
	ip netns exec "$client_ns" ip link set "$lan_peer" up
	# The LAN hands on the DNS servers the session negotiated.
	lease=$(lan_dhcp_lease)
	echo "LAN DHCPv4 lease: $lease"
	if [ "$lease" != "192.0.2.2/24 192.0.2.1 192.0.2.53,192.0.2.54" ]; then
		echo "the LAN client's lease is wrong, want 192.0.2.2/24 192.0.2.1 192.0.2.53,192.0.2.54" >&2
		cat "$work_dir/lan-status.json" >&2
		tail -100 "$work_dir/veer.log" >&2
		exit 1
	fi
	ip netns exec "$client_ns" ip addr add "${lease%% *}" dev "$lan_peer"
	ip netns exec "$client_ns" ip route replace default via 192.0.2.1 dev "$lan_peer"
	if [ "$VEER_PPPOE_BLACKBOX_FLOW_CACHE" = "1" ]; then
		# The records live in the core's flow entries; the TC engine reports
		# whether the core writes and uses them.
		fetch_kernel_runtime "$work_dir/kernel-runtime-flow-cache.json"
		if ! grep -q '"flow_cache":true' "$work_dir/kernel-runtime-flow-cache.json"; then
			cat "$work_dir/kernel-runtime-flow-cache.json" >&2
			echo "the TC engine does not use the flow cache" >&2
			exit 1
		fi
	fi
	# Echo through egress NAT, which this LAN profile covers along with TCP
	# and UDP.
	if ! ip netns exec "$client_ns" ping -c 3 -W 2 8.8.8.8; then
		dump_dataplane_state
		exit 1
	fi
	if [ "$VEER_PPPOE_BLACKBOX_RUN_IPERF" != "1" ]; then
		return
	fi
	lan_iperf upload
	if [ "$VEER_PPPOE_BLACKBOX_FLOW_CACHE" != "1" ]; then
		lan_iperf download
		return
	fi
	local_index=$(cat "/sys/class/net/$local_if/ifindex")
	lan_index=$(cat "/sys/class/net/$lan_host/ifindex")
	hits_before=$(flow_cache_hits)
	local_before=$(rx_packets "$local_if")
	lan_before=$(rx_packets "$lan_host")
	sampler_pid=
	if command -v bpftool >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
		(
			while :; do
				bpftool -j map dump name flows_v4 2>/dev/null || true
				echo
				sleep 0.5
			done
		) >"$work_dir/flow-cache-samples.txt" &
		sampler_pid=$!
	fi
	lan_iperf download
	if [ -n "$sampler_pid" ]; then
		kill "$sampler_pid" 2>/dev/null || true
		wait "$sampler_pid" 2>/dev/null || true
		sampler_pid=
	fi
	hits=$(($(flow_cache_hits) - hits_before))
	packets=$(($(rx_packets "$local_if") - local_before + $(rx_packets "$lan_host") - lan_before))
	# The interface counters count before GRO and the hits after it, so the
	# two are reported side by side rather than compared.
	echo "flow cache during the LAN download: $hits packets left from fast-path records; $local_if and $lan_host received $packets packets"
	if [ "$hits" -lt 1000 ]; then
		dump_dataplane_state
		echo "flow cache did not carry the LAN download" >&2
		exit 1
	fi
	if [ ! -s "$work_dir/flow-cache-samples.txt" ]; then
		echo "bpftool or python3 missing: skipping the per-interface record checks" >&2
		return
	fi
	if ! samples=$(flow_cache_sample_summary "$work_dir/flow-cache-samples.txt"); then
		exit 1
	fi
	samples=$(printf '%s\n' "$samples" | tr '\n' ' ')
	echo "peak TCP flow entries with a fast-path record per key ifindex: ${samples:-none}($local_if=$local_index, $lan_host=$lan_index)"
	# Replies are recorded under the local WAN boundary, the LAN's packets
	# under the port they enter.
	for expected in "$local_index:$local_if" "$lan_index:$lan_host"; do
		case " $samples" in
			*" ${expected%%:*}="*) ;;
			*)
				echo "flow cache recorded no entry under ${expected#*:}" >&2
				exit 1
				;;
		esac
	done
	# A PPPoE hook must see every packet entering its interface.
	for hooked in "$wan_host" "$pipeline_if"; do
		[ -e "/sys/class/net/$hooked/ifindex" ] || continue
		hooked_index=$(cat "/sys/class/net/$hooked/ifindex")
		case " $samples" in
			*" $hooked_index="*)
				echo "flow cache recorded entries under $hooked, where a PPPoE hook runs" >&2
				exit 1
				;;
		esac
	done
}

# An idle window with the session, its WAN boundary and the LAN up: no
# network transaction (each is a few fsynced SQLite writes, and a replace
# that changes nothing still sends a netlink event that starts the next
# repair), no write of the stored password, and CPU and disk writes of Veer
# and its plugin worker processes under the limits.
check_steady_state() {
	if ! ip -4 route show dev "$local_if" | grep -q '^default' || ! ip -6 route show table 13000 | grep -q '^default via fe80::1'; then
		echo "steady state: the WAN default routes are missing" >&2
		ip route show table all >&2
		ip -6 route show table all >&2
		exit 1
	fi
	# The password saved with the profile, as the page saves it (an update
	# keeps the session): every keepalive loads the profile with it.
	api_get_plugin_resource pppoe_client profiles blackbox >"$work_dir/steady-profile.json"
	python3 - "$work_dir/steady-profile.json" >"$work_dir/steady-profile-put.json" <<'EOF'
import json
import sys

record = json.load(open(sys.argv[1]))
record = record.get("record", record)
data = dict(record["data"])
data["password"] = "blackbox-steady-password"
print(json.dumps({"data": data, "enabled": record.get("enabled", True)}))
EOF
	curl -sS --fail-with-body -X PUT \
		-H "Authorization: Bearer $VEER_PPPOE_BLACKBOX_TOKEN" \
		-H "Content-Type: application/json" \
		--data-binary "@$work_dir/steady-profile-put.json" \
		"http://127.0.0.1:$VEER_PPPOE_BLACKBOX_PORT/api/plugins/pppoe_client/resources/profiles/blackbox" >"$work_dir/steady-profile-saved.json"
	# Let the post-session control window (5 s) and the repairs the
	# boundary's own changes started run out.
	sleep 8
	# A LAN's clients: their neighbour entries on the bridge change state all
	# the time (here 5 a second), and none of that is anything to repair.
	# The loop ends on its own a little after the window.
	(
		i=0
		while [ "$i" -lt $(((VEER_PPPOE_BLACKBOX_STEADY_SECONDS + 10) * 5)) ]; do
			state=reachable
			[ $((i / 10 % 2)) = 0 ] || state=stale
			ip neigh replace "192.0.2.$((200 + i % 10))" lladdr "02:00:00:00:01:0$((i % 10))" dev "$lan_bridge" nud "$state" 2>/dev/null || true
			i=$((i + 1))
			sleep 0.2
		done
	) &
	steady_churn=$!
	steady_rc=0
	python3 - "$work_dir/forward.db" "$veer_pid" "$VEER_PPPOE_BLACKBOX_STEADY_SECONDS" \
		"$VEER_PPPOE_BLACKBOX_STEADY_MAX_CPU_PCT" "$VEER_PPPOE_BLACKBOX_STEADY_MAX_WRITE_KBPS" <<'EOF' || steady_rc=$?
import os
import sqlite3
import sys
import time

db_path, root, seconds, max_cpu, max_kbps = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])


def tree():
    children = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat") as f:
                ppid = int(f.read().rsplit(")", 1)[1].split()[1])
        except (OSError, IndexError, ValueError):
            continue
        children.setdefault(ppid, []).append(int(entry))
    pids, todo = [], [root]
    while todo:
        pid = todo.pop()
        pids.append(pid)
        todo.extend(children.get(pid, []))
    return pids


def sample():
    db = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10)
    journal = (db.execute("SELECT MAX(seq) FROM sqlite_sequence WHERE name = 'plugin_net_transactions'").fetchone() or [0])[0] or 0
    revisions = {"/".join(row[:3]): row[3] for row in db.execute("SELECT plugin_id, resource_id, record_key, revision FROM plugin_records")}
    db.close()
    ticks = written = 0
    for pid in tree():
        try:
            with open(f"/proc/{pid}/stat") as f:
                fields = f.read().rsplit(")", 1)[1].split()
            ticks += int(fields[11]) + int(fields[12])
            with open(f"/proc/{pid}/io") as f:
                io = dict(line.split(": ") for line in f.read().splitlines())
            written += int(io["write_bytes"])
        except (OSError, KeyError, ValueError):
            continue
    return {"journal": journal, "revisions": revisions, "ticks": ticks, "written": written, "time": time.monotonic()}


def filesystem(path):
    best, kind = "", ""
    with open("/proc/mounts") as f:
        for line in f:
            fields = line.split()
            mount = fields[1]
            if (path == mount or path.startswith(mount.rstrip("/") + "/")) and len(mount) >= len(best):
                best, kind = mount, fields[2]
    return kind


before = sample()
time.sleep(seconds)
after = sample()
elapsed = after["time"] - before["time"]
journal = after["journal"] - before["journal"]
changed = {key: after["revisions"][key] - before["revisions"].get(key, 0) for key in after["revisions"]}
changed = {key: count for key, count in changed.items() if count}
secret = sum(count for key, count in changed.items() if key.startswith("pppoe_client/__secret/"))
keepalive = changed.get("pppoe_client/sessions/keepalive", 0)
cpu = 100.0 * (after["ticks"] - before["ticks"]) / os.sysconf("SC_CLK_TCK") / elapsed
kbps = (after["written"] - before["written"]) / 1024.0 / elapsed
# Writes to a tmpfs never reach the block layer: write_bytes stays 0 there.
on_tmpfs = filesystem(os.path.realpath(db_path)) in ("tmpfs", "ramfs")
disk = f"{kbps:.1f} KiB/s" + (" (database on tmpfs: not measured)" if on_tmpfs else "")
print(f"steady state over {elapsed:.1f} s: network transactions {journal}, password writes {secret}, "
      f"keepalive record writes {keepalive}, record writes {sum(changed.values())}, CPU {cpu:.2f}%, disk writes {disk}")
for key, count in sorted(changed.items(), key=lambda item: -item[1]):
    print(f"steady state: record {key} written {count} times")
failures = []
if journal:
    failures.append(f"{journal} network transactions while nothing changed")
if secret:
    failures.append(f"the stored password was written {secret} times while it did not change")
# Once a minute, plus a missed echo and its recovery on a loaded runner.
if keepalive > seconds // 60 + 3:
    failures.append(f"the healthy keepalive record was written {keepalive} times")
others = sum(changed.values()) - keepalive - secret
if others > 2:
    failures.append(f"{others} other record writes while nothing changed")
if cpu > max_cpu:
    failures.append(f"CPU {cpu:.2f}% > {max_cpu}%")
if not on_tmpfs and kbps > max_kbps:
    failures.append(f"disk writes {kbps:.1f} KiB/s > {max_kbps} KiB/s")
for failure in failures:
    print(f"steady state: {failure}", file=sys.stderr)
sys.exit(1 if failures else 0)
EOF
	kill "$steady_churn" 2>/dev/null || true
	wait "$steady_churn" 2>/dev/null || true
	ip neigh flush dev "$lan_bridge" 2>/dev/null || true
	if [ "$steady_rc" != "0" ]; then
		exit 1
	fi
}

run_blackbox() {
	sh "$PLUGIN_DIR/build.sh"
	copy_plugin
	start_topology
	start_pppoe_server
	build_veer_binary
	start_veer
	# The firewall first, as on a router that dials after boot.
	if [ "$VEER_PPPOE_BLACKBOX_FIREWALL" = "1" ]; then start_firewall; fi

	wan_boundary_fields="\"routes\": [{\"dst\":\"8.8.8.8/32\",\"dev\":$(json_string "$local_if"),\"src\":\"198.18.0.2\"}]"
	if [ "$VEER_PPPOE_BLACKBOX_STEADY_SECONDS" != "0" ]; then
		wan_boundary_fields=$(cat <<EOF
"install_default_route": true,
  "routes": [
    {"dst":"8.8.8.8/32","dev":$(json_string "$local_if"),"src":"198.18.0.2"},
    {"dst":"::/0","dev":$(json_string "$local_if"),"gateway":"fe80::1","table":13000},
    {"dst":"2001:db8:fffe::/64","dev":$(json_string "$local_if")}
  ],
  "rules": [
    {"family":"ipv4","priority":13000,"table":13000,"src":"198.18.0.2/32","dst":"203.0.113.1/32"},
    {"family":"ipv6","priority":13000,"table":254,"dst":"2001:db8:fff0::/56"},
    {"family":"ipv6","priority":13001,"table":13000,"src":"2001:db8:fff0::/56"}
  ],
  "neighbors": [{"interface":$(json_string "$local_if"),"ip":"fe80::1","mac":"02:00:00:00:00:fe","state":"permanent"}]
EOF
)
	fi

	wan_payload=$(cat <<EOF
{
  "wan_id": "blackbox",
  "profile_key": "blackbox",
  "driver": "pppoe",
  "driver_plugin": "pppoe_client",
  "state": "prepared",
  "usable": false,
  "real_interface": $(json_string "$wan_host"),
  "local_interface": $(json_string "$local_if"),
  "pipeline_interface": $(json_string "$pipeline_if"),
  "handoff_mode": "segmented_veth",
  "mtu": 1492,
  "addresses": ["198.18.0.2/32"],
  $wan_boundary_fields
}
EOF
)
	api_post_plugin_action wan_core prepare_handoff "$wan_payload" >"$work_dir/wan-prepare-action.json"
	ip -d link show dev "$local_if" | grep -q 'veth'
	ip -d link show dev "$pipeline_if" | grep -q 'veth'
	ip -d link show dev "$local_if" | grep -q 'NOARP'
	if ip -d link show dev "$pipeline_if" | grep -q 'NOARP'; then
		echo "segmented pipeline peer unexpectedly has NOARP enabled" >&2
		exit 1
	fi

	negotiate_ipv6=false
	if [ "$VEER_PPPOE_BLACKBOX_TEST_IPV6" = "1" ]; then negotiate_ipv6=true; fi
	keepalive_test_fields=
	if [ "$VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE" = "1" ]; then
		keepalive_test_fields=$(cat <<'EOF'
  "keepalive_interval_ms": 10,
  "keepalive_failure_threshold": 1,
  "keepalive_failure_grace_ms": 0,
  "keepalive_confirm_timeout_ms": 100,
  "auto_redial": true,
  "redial_retry_initial_ms": 250,
  "redial_retry_max_ms": 1000,
  "disconnect_drain_ms": 500,
EOF
)
	elif [ "$VEER_PPPOE_BLACKBOX_STEADY_SECONDS" != "0" ]; then
		# The server asks for no authentication; the stored password is
		# what each keepalive must leave alone.
		keepalive_test_fields=$(cat <<'EOF'
  "username": "blackbox",
  "password": "blackbox-steady-password",
  "keepalive_interval_ms": 2000,
EOF
)
	elif [ "$VEER_PPPOE_BLACKBOX_FIREWALL" = "1" ]; then
		keepalive_test_fields=$(cat <<'EOF'
  "keepalive_interval_ms": 500,
  "keepalive_failure_threshold": 2,
  "keepalive_failure_grace_ms": 0,
  "keepalive_confirm_timeout_ms": 250,
  "auto_redial": false,
EOF
)
	elif [ "$VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL" = "1" ]; then
		# Silence is found in about 10 s; the AC's PADT or Terminate-Request
		# at once through the session_end ring, so the trigger tells the two apart.
		keepalive_test_fields=$(cat <<'EOF'
  "keepalive_interval_ms": 3000,
  "keepalive_failure_threshold": 3,
  "keepalive_failure_grace_ms": 0,
  "keepalive_confirm_timeout_ms": 1000,
  "auto_redial": true,
  "redial_retry_initial_ms": 250,
  "redial_retry_max_ms": 1000,
EOF
)
	fi
	payload=$(cat <<EOF
{
  "interface": $(json_string "$wan_host"),
  "wan_interface": $(json_string "$wan_host"),
  "local_interface": $(json_string "$local_if"),
  "pipeline_interface": $(json_string "$pipeline_if"),
  "wan_id": "blackbox",
  "profile_key": "blackbox",
  "timeout_ms": 1000,
  "control_ack_timeout_ms": 100,
  "control_idle_timeout_ms": 10,
  "max_frames": 8,
  "negotiate_ipv4": true,
  "negotiate_ipv6": $negotiate_ipv6,
  "request_ipv6_address": false,
  "request_ipv6_router": false,
  "request_pd": false,
  "prepare_interfaces": true,
  "sync_hook_bindings": true,
  "apply_hook_bindings": true,
  "send_padt": false,
  "post_session_control_ms": 5000,
$keepalive_test_fields
  "decap_mode": $(json_string "$VEER_PPPOE_BLACKBOX_DECAP_MODE"),
  "wan_core_sync": true,
  "wan_core_required": true,
  "wan_core_apply": true
}
EOF
)
	post_traffic_probe action
	wait_for_session_up
	api_get_plugin_resource wan_core status blackbox >"$work_dir/wan-status.json"
	grep -q '"segmentation_ready":true' "$work_dir/wan-status.json"
	grep -q '"noarp_ready":true' "$work_dir/wan-status.json"
	if [ "$VEER_PPPOE_BLACKBOX_FIREWALL" = "0" ] && ip -details link show dev "$wan_host" | grep -q 'prog/xdp'; then
		echo "PPPoE TC path unexpectedly attached XDP to $wan_host" >&2
		exit 1
	fi
	if ip -details link show dev "$local_if" | grep -q 'prog/xdp'; then
		echo "PPPoE TC path unexpectedly attached XDP to $local_if" >&2
		exit 1
	fi

	ip -4 addr show dev "$local_if" | grep -q '198.18.0.2/32'
	ip -4 route show dev "$local_if" | grep -q '8.8.8.8'
	assert_tc_program_attached "$pipeline_if"
	assert_tc_program_attached "$wan_host"
	api_post_action traffic_stats '{"profile_key":"blackbox"}' >"$work_dir/traffic-before.json"
	grep -q '"available":true' "$work_dir/traffic-before.json"
	# Creating the WAN boundary can already send kernel IPv6 control traffic.
	# Verify data traffic against this baseline rather than requiring zero.
	rx_bytes_before=$(sed -n 's/.*"rx_bytes":\([0-9][0-9]*\).*/\1/p' "$work_dir/traffic-before.json")
	tx_bytes_before=$(sed -n 's/.*"tx_bytes":\([0-9][0-9]*\).*/\1/p' "$work_dir/traffic-before.json")
	test -n "$rx_bytes_before" && test -n "$tx_bytes_before"

	ip link add "$lan_host" type veth peer name "$lan_peer"
	ip link set "$lan_host" up
	ip link set "$lan_peer" up
	ethtool -K "$lan_host" gro on >/dev/null
	assert_gro_enabled "$lan_host"
	lan_payload=$(cat <<EOF
{
  "lan_id": "blackbox",
  "bridge": $(json_string "$lan_bridge"),
  "ports": [$(json_string "$lan_host")],
  "addresses": ["192.0.2.1/24"],
  "mtu": 1500,
  "wan_ref": "blackbox",
  "wan_egress_interface": $(json_string "$local_if"),
  "protocol": "tcp+udp+icmp",
  "auto_egress_nat": true,
  "dhcpv4_enabled": true,
  "dhcpv4_pool_start": "192.0.2.2",
  "dhcpv4_pool_end": "192.0.2.2",
  "dns_mode": "auto"
}
EOF
)
	api_post_plugin_action lan_core apply_network "$lan_payload" >"$work_dir/lan-apply-action.json"
	api_get_plugin_resource lan_core status blackbox >"$work_dir/lan-status.json"
	grep -q '"segmentation_ready":true' "$work_dir/lan-status.json"
	grep -q '"member_gro":{"applied":false' "$work_dir/lan-status.json"
	assert_gro_enabled "$lan_host"
	if [ "$VEER_PPPOE_BLACKBOX_SETTLE_SECONDS" != "0" ]; then
		sleep "$VEER_PPPOE_BLACKBOX_SETTLE_SECONDS"
	fi
	if [ "$VEER_PPPOE_BLACKBOX_STEADY_SECONDS" != "0" ]; then
		check_steady_state
	fi
	start_capture "$work_dir/wan-data.pcap"
	if ! ping -I "$local_if" -c 3 -W 2 8.8.8.8; then
		stop_capture
		dump_dataplane_state
		exit 1
	fi
	ping -I "$local_if" -c 2 -W 2 -s 1400 8.8.8.8
	if [ "$VEER_PPPOE_BLACKBOX_TEST_IPV6" = "1" ]; then
		server_ppp=$(ip netns exec "$server_ns" ip -o link show | sed -n 's/^[0-9][0-9]*: \(ppp[0-9][0-9]*\):.*/\1/p' | head -n 1)
		if [ -z "$server_ppp" ]; then
			echo "PPPoE server has no PPP interface for IPv6 data test" >&2
			dump_dataplane_state
			exit 1
		fi
		ip netns exec "$server_ns" ip -6 addr replace 2001:db8:ffff::1/128 dev "$server_ppp" nodad
		ip netns exec "$server_ns" ip -6 route replace 2001:db8:ffff::2/128 dev "$server_ppp"
		ip -6 addr replace 2001:db8:ffff::2/128 dev "$local_if" nodad
		ip -6 route replace 2001:db8:ffff::1/128 dev "$local_if" src 2001:db8:ffff::2
		ping -6 -I "$local_if" -c 3 -W 2 2001:db8:ffff::1
	fi
	if [ "$VEER_PPPOE_BLACKBOX_RUN_IPERF" = "1" ]; then
	iperf_port=$((56000 + ($$ % 1000)))
	ip netns exec "$server_ns" iperf3 -s -B 8.8.8.8 -p "$iperf_port" --one-off >"$work_dir/iperf-server.log" 2>&1 &
	iperf_pid=$!
	sleep 0.3
	ip netns exec "$server_ns" ss -ltnp "sport = :$iperf_port" >"$work_dir/iperf-listen.log" 2>&1 || true
	if ! timeout "$((VEER_PPPOE_BLACKBOX_SECONDS + 15))" iperf3 -c 8.8.8.8 -B 198.18.0.2 -p "$iperf_port" --connect-timeout 3000 -t "$VEER_PPPOE_BLACKBOX_SECONDS" -P "$VEER_PPPOE_BLACKBOX_PARALLEL" >"$work_dir/iperf-client.log" 2>&1; then
		stop_capture
		dump_dataplane_state
		cat "$work_dir/iperf-client.log" >&2 || true
		cat "$work_dir/iperf-server.log" >&2 || true
		cat "$work_dir/iperf-listen.log" >&2 || true
		kill "$iperf_pid" 2>/dev/null || true
		iperf_pid=
		exit 1
	fi
	cat "$work_dir/iperf-client.log"
	if [ "$VEER_PPPOE_BLACKBOX_PARALLEL" -gt 1 ]; then
		zero_intervals=$(grep -Ec '^\[SUM\].*0\.00 Bytes[[:space:]]+0\.00 bits/sec' "$work_dir/iperf-client.log" || true)
	else
		zero_intervals=$(grep -Ec '^\[[[:space:]]*[0-9]+\].*0\.00 Bytes[[:space:]]+0\.00 bits/sec' "$work_dir/iperf-client.log" || true)
	fi
	if [ "$zero_intervals" -gt 1 ]; then
		stop_capture
		dump_dataplane_state
		echo "iperf3 observed $zero_intervals zero-throughput interval(s)" >&2
		exit 1
	fi
	stop_capture
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		if ! kill -0 "$iperf_pid" 2>/dev/null; then
			wait "$iperf_pid" || true
			iperf_pid=
			break
		fi
		sleep 0.2
	done
	if [ -n "$iperf_pid" ]; then
		cat "$work_dir/iperf-server.log" >&2 || true
		kill "$iperf_pid" 2>/dev/null || true
		iperf_pid=
		echo "iperf3 server did not exit after client completed" >&2
		exit 1
	fi
	iperf_pid=
	fi
	if [ "$VEER_PPPOE_BLACKBOX_LAN_TRAFFIC" = "1" ]; then
		run_lan_traffic
	fi
	if [ "$VEER_PPPOE_BLACKBOX_FIREWALL" = "1" ]; then
		assert_firewall_filters "bound before the dial" 1 0
		firewall_policy 8.8.8.8/32 8.8.4.4/32
		assert_firewall_filters "with both sources allowed" 1 1
		firewall_policy 8.8.8.8/32
		assert_firewall_filters "with one of them taken back" 1 0
		assert_firewall_keepalive
	fi
	api_post_action traffic_stats '{"profile_key":"blackbox"}' >"$work_dir/traffic-after.json"
	grep -q '"available":true' "$work_dir/traffic-after.json"
	grep -Eq '"rx_bytes":[1-9][0-9]*' "$work_dir/traffic-after.json"
	grep -Eq '"tx_bytes":[1-9][0-9]*' "$work_dir/traffic-after.json"
	rx_bytes_after=$(sed -n 's/.*"rx_bytes":\([0-9][0-9]*\).*/\1/p' "$work_dir/traffic-after.json")
	tx_bytes_after=$(sed -n 's/.*"tx_bytes":\([0-9][0-9]*\).*/\1/p' "$work_dir/traffic-after.json")
	test "$rx_bytes_after" -gt "$rx_bytes_before"
	test "$tx_bytes_after" -gt "$tx_bytes_before"
	# Redial installs a new tunnel and resets its counters, so run it only
	# after comparing data traffic within the original tunnel generation.
	if [ "$VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL" = "1" ]; then
		test_automatic_redial
	fi
	{
		echo '=== local ==='
		ip -s -s link show dev "$local_if"
		echo '=== pipeline ==='
		ip -s -s link show dev "$pipeline_if"
		echo '=== wan host ==='
		ip -s -s link show dev "$wan_host"
		echo '=== wan peer ==='
		ip netns exec "$server_ns" ip -s -s link show dev "$wan_peer"
		echo '=== server ppp ==='
		ip netns exec "$server_ns" ip -s -s link show | grep -A8 -E 'ppp[0-9]+:' || true
		echo '=== pipeline tc ==='
		tc -s filter show dev "$pipeline_if" ingress
		echo '=== wan tc ==='
		tc -s filter show dev "$wan_host" ingress
	} >"$work_dir/link-stats-after.txt" 2>&1
	assert_gro_enabled "$lan_host"
	api_post_plugin_action lan_core teardown '{"key":"blackbox"}' >"$work_dir/lan-teardown.json"
	assert_gro_enabled "$lan_host"

	api_post_action debug_stats '{}' >"$work_dir/debug-stats-action.json"
	api_get_resource sessions debug_stats >"$work_dir/debug-stats.json"
	grep -q '"local_encap_path":' "$work_dir/debug-stats.json"
	grep -q '"pppoe_seen":' "$work_dir/debug-stats.json"

	start_capture "$work_dir/wan-control.pcap"
	api_post_action disconnect "{\"profile_key\":\"blackbox\",\"interface\":$(json_string "$wan_host")}" >"$work_dir/disconnect-action.json"
	wait_for_session_disconnected
	wait_for_server_session_release
	if [ "$VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE" = "1" ]; then
		sleep 1
		api_get_resource sessions last >"$work_dir/session-disconnect-settled.json"
		grep -q '"phase":"disconnected"' "$work_dir/session-disconnect-settled.json"
		if ip netns exec "$server_ns" ip -o link show 2>/dev/null | grep -Eq 'ppp[0-9]+:'; then
			echo "queued PPPoE timer revived the manually disconnected session" >&2
			exit 1
		fi
	fi
	sleep 1
	post_traffic_probe redial-action
	wait_for_session_up
	if ! ping -I "$local_if" -c 3 -W 2 8.8.8.8; then
		dump_dataplane_state
		exit 1
	fi
	if [ "$VEER_PPPOE_BLACKBOX_FIREWALL" = "1" ]; then
		assert_firewall_filters "after a redial" 1 0
		assert_firewall_counted
	fi
	api_post_action disconnect "{\"profile_key\":\"blackbox\",\"interface\":$(json_string "$wan_host")}" >"$work_dir/redial-disconnect-action.json"
	wait_for_session_disconnected
	wait_for_server_session_release
	if [ "$VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE" = "1" ]; then
		sleep 1
		api_get_resource sessions last >"$work_dir/redial-disconnect-settled.json"
		grep -q '"phase":"disconnected"' "$work_dir/redial-disconnect-settled.json"
		if ip netns exec "$server_ns" ip -o link show 2>/dev/null | grep -Eq 'ppp[0-9]+:'; then
			echo "queued PPPoE timer revived the final disconnected session" >&2
			exit 1
		fi
	fi
	stop_capture
	api_post_plugin_action wan_core teardown "{\"wan_id\":\"blackbox\",\"profile_key\":\"blackbox\",\"local_interface\":$(json_string "$local_if"),\"pipeline_interface\":$(json_string "$pipeline_if"),\"handoff_mode\":\"segmented_veth\"}" >"$work_dir/wan-teardown.json"
	if ip link show dev "$local_if" >/dev/null 2>&1; then
		echo "wan_core teardown left $local_if behind" >&2
		exit 1
	fi
	if ip link show dev "$pipeline_if" >/dev/null 2>&1; then
		echo "wan_core teardown left $pipeline_if behind" >&2
		exit 1
	fi
}

run_blackbox
