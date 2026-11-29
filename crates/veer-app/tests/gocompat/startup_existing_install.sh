#!/bin/sh
# Phase 3 exit check (docs/RIIR.md §4): the Rust daemon starts on an
# existing installation's config and database, and the Go baseline starts
# again on the directory the Rust daemon used (rollback).
#
# In a private network namespace with fixed links (the api_core_netns.sh
# topology) and a private mount namespace (/run/netns tmpfs, a private
# bpffs for the pinned objects, also over /sys/fs/bpf):
#   1. Go creates the installation: config.json, then through the API the
#      rules, a site, a range, an egress NAT, a managed network with a
#      reservation, an IPv6 assignment and records of a native fixture
#      plugin (native_echo with a secret field); stop.
#   2. Go starts on it: readyz, every read-only route (snapshot "go"),
#      forwarding through a user-space rule, SIGTERM.
#   3. Rust starts on the same directory: the same, compared with 2.
#   4. Go starts again on the directory Rust used: compared with 2.
# Each run: the startup and shutdown lines in Go's order (compared with
# run 2), exit status 0 within the API's 15 s shutdown timeout plus
# stopAll, no process of the binaries or of the plugin worker left.
#
# usage (Linux, root, absolute paths):
#   startup_existing_install.sh <go veer> <rust veer> <work dir> <veer-plugin-worker> <libnative_echo.so>
# The Go binary: GOOS=linux CGO_ENABLED=0 GOTOOLCHAIN=go1.26.11 go build
# in a `git archive riir-go-baseline` copy (with internal/app/ebpf/*.o);
# the Rust one: cargo zigbuild --target x86_64-unknown-linux-musl -p veer.
# The plugin worker and the echo library: cargo zigbuild --target
# x86_64-unknown-linux-gnu.2.17 -p veer-plugin-worker -p
# veer-plugin-example-echo. startup_driver.py must sit next to this script.
# Results and logs stay in <work dir>/out; the script exits non-zero when a
# comparison fails.
set -eu
if [ "${RIIR_STARTUP_INNER:-}" != 1 ]; then
	exec flock /root/.veer-fw.lock unshare --net --mount env RIIR_STARTUP_INNER=1 sh "$0" "$@"
fi
GO_BIN=$1
RUST_BIN=$2
WORK=$3
WORKER=$4
ECHO_LIB=$5
HERE=$(cd "$(dirname "$0")" && pwd)
DRIVER="python3 $HERE/startup_driver.py"

mount --make-rprivate /
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
BPFFS=/dev/shm/bpffs-startup-$$
mkdir -p "$BPFFS"
mount -t bpf bpf "$BPFFS"
mount -t bpf bpf /sys/fs/bpf
export VEER_TEST_BPFFS="$BPFFS"
ip link set lo up
ip link add veer-br0 address 02:00:00:00:30:01 type bridge
ip addr add 198.51.100.1/24 dev veer-br0
ip link add veer-tap0 address 02:00:00:00:10:01 type dummy
ip link set veer-tap0 master veer-br0
ip link add veer-tap1 address 02:00:00:00:10:02 type dummy
ip link set veer-tap1 master veer-br0
ip link add veer-wan0 address 02:00:00:00:20:01 type dummy
ip addr add 192.0.2.10/24 dev veer-wan0
ip -6 addr add 2001:db8::10/64 dev veer-wan0 nodad
ip link add veer-wan1 address 02:00:00:00:20:02 type dummy
ip addr add 203.0.113.10/24 dev veer-wan1
for l in veer-br0 veer-tap0 veer-tap1 veer-wan0 veer-wan1; do ip link set "$l" up; done

INST=$WORK/install
OUT=$WORK/out
rm -rf "$INST" "$OUT"
mkdir -p "$INST/plugins/native_echo/lib" "$OUT" "$WORK/tmp"
TOKEN=0123456789abcdefghijklmnopqrstuv
ADMIN=fedcba9876543210fedcba9876543210
URL=http://127.0.0.1:18080
cat > "$INST/config.json" <<EOF
{
  "web_bind": "127.0.0.1",
  "web_port": 18080,
  "web_token": "$TOKEN",
  "plugin_admin_token": "$ADMIN",
  "default_engine": "auto",
  "max_workers": 2,
  "plugins_enabled": true,
  "plugins_dir": "plugins",
  "plugins_min_sandbox_level": "none",
  "plugins_require_signed_packages": false,
  "plugins_remote_install_enabled": true
}
EOF
cp "$ECHO_LIB" "$INST/plugins/native_echo/lib/libnative_echo.so"
cat > "$INST/plugins/native_echo/plugin.json" <<'EOF'
{
  "api_version": "v1",
  "id": "native_echo",
  "name": "Native Echo",
  "version": "1.0.0",
  "kind": "control",
  "stability": "lab",
  "control": {
    "library": {"x86_64-linux-gnu": {"path": "lib/libnative_echo.so"}},
    "worker": "shared",
    "permissions": ["kv", "plugin.register", "resource", "timer", "worker"],
    "register": {
      "actions": [{"id": "echo", "runtime_update": "runtime_query"}, {"id": "count", "runtime_update": "runtime_query"}],
      "resources": [
        {"id": "items", "methods": ["list", "get", "create", "update", "delete"], "runtime_update": "none", "max_records": 8,
         "schema_version": 1, "schema": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}, "port": {"type": "integer"}}, "additionalProperties": false}},
        {"id": "vault", "methods": ["list", "get", "create", "update", "delete"], "runtime_update": "none", "secret_fields": ["password"]}
      ]
    }
  }
}
EOF

export TMPDIR=$WORK/tmp
export VEER_PLUGIN_WORKER=$WORKER
export VEER_BPF_STATE_DIR=$BPFFS/forward
export VEER_RUNTIME_STATE_DIR=$INST/.kernel-state
export VEER_HOT_RESTART_MARKER=$INST/hot-restart.marker

PID=""
ECHO_PID=""
cleanup() {
	[ -n "$PID" ] && kill -KILL "$PID" 2>/dev/null || true
	[ -n "$ECHO_PID" ] && kill "$ECHO_PID" 2>/dev/null || true
	for p in $(pgrep -f "^($GO_BIN|$RUST_BIN|$WORKER)( |$)" 2>/dev/null); do kill -KILL "$p" 2>/dev/null || true; done
	umount /sys/fs/bpf 2>/dev/null || true
	umount "$BPFFS" 2>/dev/null || true
	rmdir "$BPFFS" 2>/dev/null || true
}
trap cleanup EXIT

$DRIVER echo 19002 1200 &
ECHO_PID=$!

status=0
start() { # binary label
	(cd "$INST" && exec "$1" --config config.json) > "$OUT/$2.log" 2>&1 &
	PID=$!
	if ! $DRIVER wait-ready "$URL" 90; then
		echo "== $2 did not become ready"; tail -30 "$OUT/$2.log"; status=1
	fi
}
stop() { # label
	t0=$(date +%s%N)
	kill -TERM "$PID"
	code=0
	wait "$PID" || code=$?
	t1=$(date +%s%N)
	ms=$(( (t1 - t0) / 1000000 ))
	PID=""
	left=$(pgrep -fa "^($GO_BIN|$RUST_BIN|$WORKER)( |$)" 2>/dev/null || true)
	echo "$1: exit $code after ${ms} ms; left running: ${left:-nothing}"
	[ "$code" = 0 ] || status=1
	[ "$ms" -lt 30000 ] || status=1
	[ -z "$left" ] || status=1
	[ ! -e "$INST/.forward-run" ] || ls -la "$INST/.forward-run" || true
	$DRIVER logs "$OUT/$1.log" "$OUT/$1-log.json"
}
run() { # binary label
	start "$1" "$2"
	sleep 3
	$DRIVER forward 19001 "through $2" 30 || status=1
	$DRIVER snapshot "$URL" "$TOKEN" "$ADMIN" "$OUT/$2.json"
	stop "$2"
}

echo "== 1. Go creates the installation"
start "$GO_BIN" go-create
$DRIVER populate "$URL" "$TOKEN" "$ADMIN" "$OUT/created.json" || status=1
sleep 3
$DRIVER snapshot "$URL" "$TOKEN" "$ADMIN" "$OUT/go-create.json"
stop go-create
ls -la "$INST"

echo "== 2. Go starts on it"
run "$GO_BIN" go
echo "== 3. Rust starts on the same directory"
run "$RUST_BIN" rust
echo "== 4. Go starts again on the directory Rust used"
run "$GO_BIN" go-rollback

echo "== comparisons"
$DRIVER compare "$OUT/go.json" "$OUT/rust.json" "rust vs go" || status=1
$DRIVER compare "$OUT/go.json" "$OUT/go-rollback.json" "go rollback vs go" || status=1
$DRIVER compare-logs "$OUT/go-log.json" "$OUT/rust-log.json" "rust log vs go" || status=1
$DRIVER compare-logs "$OUT/go-log.json" "$OUT/go-rollback-log.json" "go rollback log vs go" || status=1
echo "startup harness: status $status"
exit $status
