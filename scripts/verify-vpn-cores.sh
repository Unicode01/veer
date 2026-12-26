#!/usr/bin/env sh
# Real Mihomo and sing-box WANs and the managed process lifecycle, against
# the Rust build (docs/riir/phase4.md §10): the in-process tests are the
# Rust ports in the veer-app library test binary; the tests that drive a
# daemon are the Go originals as a black-box driver (the Go baseline's
# sources with crates/veer-app/tests/gocompat/blackbox_driver.patch; this
# tree has no Go) starting the Rust veer (FORWARD_PERF_BINARY).
#
# Inputs (built here with cargo, go and node when not given; a test host
# without them passes prebuilt Linux builds of this tree, the bundled
# plugins already built in the tree):
#   VEER_VPN_APP_TEST     veer-app library test binary
#                         (cargo test --no-run --lib -p veer-app)
#   VEER_VPN_TEST_BINARY  the Go driver (gocompat/go_driver_build.sh, from
#                         the Go baseline: git or VEER_GO_SRC)
#   FORWARD_PERF_BINARY   the Rust veer (cargo build --release -p veer)
#   VEER_TEST_MIHOMO, VEER_TEST_SING_BOX  the cores (else downloaded from
#                         their GitHub releases, SHA-256 checked)
#   VEER_PLUGIN_WORKER    the plugin worker (default
#                         internal/app/pluginworker/<triple>/veer-plugin-worker)
#   VEER_VPN_PLUGIN_TEST  the vpn_core library test binary (cargo test
#                         --no-run --lib -p veer-plugin-vpn-core): its
#                         real-core tests (configuration checks, rule sets
#                         reloaded in running cores) run from it
# With all three binaries given, the source checks (the vpn_core Node test,
# its real-core tests unless VEER_VPN_PLUGIN_TEST is given, the native
# plugin build) are skipped.
#
# usage: verify-vpn-cores.sh [all|cores|multi-exit]
#   cores       the plugin's real-core tests, the in-process tests, the core
#               and chained-exit daemon tests and the delegated-cgroup limits
#   multi-exit  the multi-exit daemon test
#   all         both (default); CI runs the two in parallel
set -eu

PART=${1:-all}
case "$PART" in
    all) driver_tests='TestVPNCoreLinuxIntegration|TestVPNMultiExitLinuxIntegration|TestVPNChainedExitLinuxIntegration' ;;
    cores) driver_tests='TestVPNCoreLinuxIntegration|TestVPNChainedExitLinuxIntegration' ;;
    multi-exit) driver_tests='TestVPNMultiExitLinuxIntegration' ;;
    *) echo "usage: $0 [all|cores|multi-exit]" >&2; exit 2 ;;
esac

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
# shellcheck source=/dev/null
. "$ROOT_DIR/scripts/rust-env.sh"
WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/veer-vpn-cores.XXXXXX")
trap 'rm -rf "$WORK_DIR"' EXIT HUP INT TERM

if [ -z "${VEER_TEST_MIHOMO:-}" ] || [ -z "${VEER_TEST_SING_BOX:-}" ]; then
    case "$(uname -m)" in
        x86_64|amd64) ;;
        *) echo 'Provide VEER_TEST_MIHOMO and VEER_TEST_SING_BOX for this architecture' >&2; exit 1 ;;
    esac
    curl -fL --retry 2 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.33/mihomo-linux-amd64-compatible-v1.19.33.gz' -o "$WORK_DIR/mihomo.gz"
    curl -fL --retry 2 'https://github.com/SagerNet/sing-box/releases/download/v1.14.4/sing-box-1.14.4-linux-amd64.tar.gz' -o "$WORK_DIR/sing-box.tar.gz"
    (
        cd "$WORK_DIR"
        printf '%s\n' '386508bfb1c72c43b6a0eda73708ecdce82546581b0ebcb16366c53757c622b6  mihomo.gz' \
            '699a1b510aa4396b2176d32d1181920399ebf1e267835da6f3b598d0f7c24968  sing-box.tar.gz' | sha256sum -c -
        gzip -dc mihomo.gz > mihomo
        tar -xzf sing-box.tar.gz --strip-components=1 sing-box-1.14.4-linux-amd64/sing-box
        chmod 755 mihomo sing-box
    )
    VEER_TEST_MIHOMO="$WORK_DIR/mihomo"
    VEER_TEST_SING_BOX="$WORK_DIR/sing-box"
fi
export VEER_TEST_MIHOMO VEER_TEST_SING_BOX
cd "$ROOT_DIR"

target_dir() {
    case "${CARGO_TARGET_DIR:-}" in
        '') printf '%s\n' "$ROOT_DIR/target" ;;
        /*) printf '%s\n' "$CARGO_TARGET_DIR" ;;
        *) printf '%s\n' "$ROOT_DIR/$CARGO_TARGET_DIR" ;;
    esac
}

APP_TEST=${VEER_VPN_APP_TEST:-}
DRIVER=${VEER_VPN_TEST_BINARY:-}
VEER=${FORWARD_PERF_BINARY:-}
PLUGIN_TEST=${VEER_VPN_PLUGIN_TEST:-}
if [ -z "$APP_TEST" ] || [ -z "$DRIVER" ] || [ -z "$VEER" ]; then
    node --test plugins/vpn_core/test-share.test.js
    # The native control side generates the core configurations the cores check.
    if [ -z "$PLUGIN_TEST" ] && [ "$PART" != multi-exit ]; then
        cargo test --locked -p veer-plugin-vpn-core --lib real_core
    fi
    bash scripts/build-native-plugins.sh
fi
if [ -n "$PLUGIN_TEST" ] && [ "$PART" != multi-exit ]; then
    (
        cd "$ROOT_DIR/plugins/vpn_core"
        # generated_configurations_pass_the_real_core_check,
        # rule_set_configurations_pass_the_real_core_check_in_a_work_dir,
        # real_cores_load_a_changed_rule_set_and_keep_their_connections
        "$PLUGIN_TEST" real_core --nocapture --test-threads=1 >"$WORK_DIR/core-check.log" 2>&1
    ) || { cat "$WORK_DIR/core-check.log"; exit 1; }
    cat "$WORK_DIR/core-check.log"
    if ! grep -q '^test result: ok. 3 passed; 0 failed' "$WORK_DIR/core-check.log" ||
        [ "$(grep -c 'rule sets reloaded in the running core' "$WORK_DIR/core-check.log")" != 2 ]; then
        echo 'the real-core tests of the plugin did not all run' >&2
        exit 1
    fi
fi
if [ -z "$APP_TEST" ]; then
    APP_TEST=$(cargo test --locked --no-run --lib -p veer-app --message-format=json-render-diagnostics |
        python3 -c 'import json, sys
found = [m["executable"] for m in (json.loads(l) for l in sys.stdin if l.startswith("{"))
         if m.get("reason") == "compiler-artifact" and m.get("executable") and m.get("profile", {}).get("test")]
print(found[-1] if found else "")')
    [ -n "$APP_TEST" ] || { echo 'cargo did not report the veer-app test binary' >&2; exit 1; }
fi
if [ -z "$DRIVER" ]; then
    DRIVER="$WORK_DIR/vpn.test"
    sh "$ROOT_DIR/crates/veer-app/tests/gocompat/go_driver_build.sh" "$DRIVER"
fi
if [ -z "$VEER" ]; then
    CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO:-false} \
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-16} \
        cargo build --locked --release -p veer
    VEER="$(target_dir)/release/veer"
fi
export FORWARD_PERF_BINARY="$VEER"
case "$(uname -m)" in
    x86_64|amd64) triple=x86_64-linux-gnu ;;
    aarch64|arm64) triple=aarch64-linux-gnu ;;
    *) triple=unsupported ;;
esac
export VEER_PLUGIN_WORKER="${VEER_PLUGIN_WORKER:-$ROOT_DIR/internal/app/pluginworker/$triple/veer-plugin-worker}"

# Go's TestPluginManagedProcess.* and TestPluginBinary.* (the real cores'
# install included) and TestVPNMultiExitTCAttachmentRollback, ported: the
# process keeper and binary store tests, the managed-process hand-off and
# the TC attachment rollback. The interop and network-only tests are left
# out, as Go's pattern had none of them (the private namespace has no
# network: the real Xray release test runs by hand with
# VEER_TEST_XRAY_RELEASES). They run in the private-namespace wrapper (the
# rollback test makes a dummy link; Go re-ran itself under unshare --net
# for it).
if [ "$PART" != multi-exit ]; then
    sh "$ROOT_DIR/crates/veer-app/tests/gocompat/netns_wrap.sh" --tag vpn-cores --mask-udev -- \
        env VEER_RUN_VPN_CORE_TESTS=1 "$APP_TEST" --include-ignored --test-threads=1 \
        plugin_control_process::tests:: plugin_process_handoff_linux::tests:: plugin_process_binaries::tests:: \
        kernel_runtime_linux::tests::root_vpn_multi_exit_tc_attachment_rollback \
        --skip process_handoff_interop --skip https_fetcher_follows_a_real_release \
        --skip xray_release_installs_switches_and_rolls_back
fi
# The tests that drive a daemon: the Rust veer through its API.
(
    cd "$ROOT_DIR/internal/app"
    VEER_RUN_VPN_CORE_TESTS=1 "$DRIVER" -test.run="^($driver_tests)\$" \
        -test.count=1 -test.v -test.timeout=20m
)
[ "$PART" != multi-exit ] || exit 0
# A service-owned delegated cgroup lets the strict test verify real quotas,
# rather than silently degrading in the runner's shared cgroup.
cp "$APP_TEST" "$WORK_DIR/veer-app.test"
systemd-run --quiet --wait --pipe --collect --unit="veer-vpn-limits-$$" \
    --property=Delegate=yes --working-directory="$ROOT_DIR" \
    env VEER_RUN_VPN_PROCESS_LIMITS_TEST=1 "VEER_PLUGIN_WORKER=$VEER_PLUGIN_WORKER" "$WORK_DIR/veer-app.test" \
    --exact plugin_control_process::tests::full_resource_limits --show-output --test-threads=1 >"$WORK_DIR/limits.log" 2>&1 ||
    { cat "$WORK_DIR/limits.log"; exit 1; }
cat "$WORK_DIR/limits.log"
# An --exact filter that matches nothing passes with "0 passed"; a skip prints "skip:".
if ! grep -q '^test result: ok. 1 passed; 0 failed' "$WORK_DIR/limits.log" || grep -q '^skip' "$WORK_DIR/limits.log"; then
    echo 'the delegated-cgroup limits test did not run' >&2
    exit 1
fi
