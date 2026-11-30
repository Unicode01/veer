#!/usr/bin/env bash
set -euo pipefail

[[ ${EUID} == 0 ]] || { echo 'requires root and systemd' >&2; exit 1; }
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SERVICE_NAME="veer-platform-$$"
SERVICE_FILE="/run/systemd/system/${SERVICE_NAME}.service"
INSTALL_DIR="$(mktemp -d /opt/veer-platform.XXXXXX)"
export HOT_RESTART_MARKER="${INSTALL_DIR}/.hot"
export BPF_STATE_DIR="/sys/fs/bpf/${SERVICE_NAME}"
export RUNTIME_STATE_DIR="${INSTALL_DIR}/.state"
export SERVICE_MANAGER=systemd
namespace="${SERVICE_NAME}"
mounted_bpffs=0
cleanup() {
    systemctl stop "$SERVICE_NAME" "${SERVICE_NAME}-prepare" >/dev/null 2>&1 || true
    journalctl -u "$SERVICE_NAME" --no-pager -n 100 || true
    ip netns del "$namespace" >/dev/null 2>&1 || true
    rm -f -- "$SERVICE_FILE" "${SERVICE_FILE%/*}/${SERVICE_NAME}-prepare.service"
    systemctl reset-failed "$SERVICE_NAME" "${SERVICE_NAME}-prepare" >/dev/null 2>&1 || true
    systemctl daemon-reload
    rmdir "$BPF_STATE_DIR" 2>/dev/null || true
    if [[ "$mounted_bpffs" == 1 ]]; then
        umount /sys/fs/bpf
    fi
    rm -rf -- "$INSTALL_DIR"
}
trap cleanup EXIT

mkdir -p /run/netns /sys/fs/bpf "$RUNTIME_STATE_DIR"
if ! mountpoint -q /sys/fs/bpf; then
    mount -t bpf bpf /sys/fs/bpf
    mounted_bpffs=1
fi
mkdir -p "$BPF_STATE_DIR"
# The service runs a test binary: VEER_PLATFORM_TEST_FORMAT says which,
# rust (the default: the veer-app library test binary, the Rust ports of
# the two tests through libtest filters) or go (go test -c ./internal/app
# of the Go sources, the riir-go-baseline A/B). VEER_PLATFORM_TEST_BINARY
# is a prebuilt one; else it is built here (cargo test --no-run --lib -p
# veer-app, or go test -c). The Rust binary must embed the plugin worker
# (scripts/build-all-ebpf.sh or build-native-plugins.sh before cargo).
format=${VEER_PLATFORM_TEST_FORMAT:-rust}
case "$format" in
go)
    lifecycle_args='-test.v -test.run=^TestPluginHostMountNamespaceServiceLifecycle$ -test.count=1 -test.timeout=2m'
    worker_args='-test.v -test.run=^TestPluginNativeWorkerServiceLaunch$ -test.count=1 -test.timeout=2m'
    ;;
rust)
    lifecycle_args='--exact plugin_control_netns_linux::tests::plugin_host_mount_namespace_service_lifecycle --nocapture --test-threads=1'
    worker_args='--ignored --exact plugin_native_engine::tests::linux::root_plugin_native_worker_service_launch --nocapture --test-threads=1'
    ;;
*) echo "VEER_PLATFORM_TEST_FORMAT must be go or rust" >&2; exit 1 ;;
esac
if [[ -n "${VEER_PLATFORM_TEST_BINARY:-}" ]]; then
    install -m 755 "$VEER_PLATFORM_TEST_BINARY" "${INSTALL_DIR}/veer"
elif [[ "$format" == go ]]; then
    (cd "$ROOT_DIR" && CGO_ENABLED=0 go test -c -o "${INSTALL_DIR}/veer" ./internal/app)
else
    # shellcheck source=/dev/null
    . "$ROOT_DIR/scripts/rust-env.sh"
    rust_test_binary=$(cd "$ROOT_DIR" && cargo test --locked --no-run --lib -p veer-app --message-format=json-render-diagnostics |
        python3 -c 'import json, sys
found = [m["executable"] for m in (json.loads(l) for l in sys.stdin if l.startswith("{"))
         if m.get("reason") == "compiler-artifact" and m.get("executable") and m.get("profile", {}).get("test")]
print(found[-1] if found else "")')
    [[ -n "$rust_test_binary" ]] || { echo 'cargo did not report the veer-app test binary' >&2; exit 1; }
    install -m 755 "$rust_test_binary" "${INSTALL_DIR}/veer"
fi
if [[ "$format" == rust ]]; then
    # An --exact filter that matches nothing passes with "0 passed".
    for args in "$lifecycle_args" "$worker_args"; do
        # shellcheck disable=SC2086
        [[ $("${INSTALL_DIR}/veer" --list $args | grep -c ': test$') == 1 ]] || { echo "no test matches: $args" >&2; exit 1; }
    done
fi
python3 "$ROOT_DIR/scripts/verify-platform-behavior.py" --library deploy > "${INSTALL_DIR}/service-functions.sh"
# shellcheck source=/dev/null
source "${INSTALL_DIR}/service-functions.sh"

for phase in create reuse delete; do
    write_service_definition
    sed -i '/^ExecStart=/d; /^Restart=/d' "$SERVICE_FILE"
    cat >> "$SERVICE_FILE" <<EOF

[Service]
Type=oneshot
Restart=no
ExecStart=${INSTALL_DIR}/veer ${lifecycle_args}
Environment=VEER_RUN_SERVICE_PLATFORM_TEST=1
Environment=VEER_SERVICE_TEST_PHASE=${phase}
Environment=VEER_SERVICE_TEST_NAMESPACE=${namespace}
Environment=VEER_SERVICE_TEST_IDENTITY_FILE=${INSTALL_DIR}/identity.json
EOF
    prepare_selinux_labels
    systemd-analyze verify "$SERVICE_FILE"
    systemctl daemon-reload
    systemctl start "$SERVICE_NAME"
    if [[ "$phase" == delete ]]; then
        [[ ! -e "/run/netns/${namespace}" ]]
    else
        ip netns exec "$namespace" true
    fi
done
echo 'deployment service namespace lifecycle: passed'

write_service_definition
sed -i '/^ExecStart=/d; /^Restart=/d' "$SERVICE_FILE"
cat >> "$SERVICE_FILE" <<EOF

[Service]
Type=oneshot
Restart=no
ExecStart=${INSTALL_DIR}/veer ${worker_args}
EOF
prepare_selinux_labels
systemd-analyze verify "$SERVICE_FILE"
systemctl daemon-reload
systemctl start "$SERVICE_NAME"
journalctl -u "$SERVICE_NAME" --no-pager -o cat > "${INSTALL_DIR}/service.log"
if [[ "$format" == go ]]; then
    skipped='--- SKIP:' passed='--- PASS: TestPluginNativeWorkerServiceLaunch'
else
    # The Rust tests print skip: or skipped: lines.
    skipped='skip:|skipped:' passed='test result: ok. 1 passed'
fi
if grep -E -- "$skipped" "${INSTALL_DIR}/service.log"; then
    echo 'deployment service plugin worker test was skipped' >&2
    exit 1
fi
grep -F -- "$passed" "${INSTALL_DIR}/service.log"
echo 'deployment service plugin worker: passed'
