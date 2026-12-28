#!/usr/bin/env sh
# The plugin release gates (docs/riir/phase4.md §10): every check runs
# against the Rust build. The product tests are the Rust ports of the Go
# tests (the veer-app library test binary, by exact libtest name); the
# tests that drive a daemon from outside keep their Go originals as a
# black-box driver (the Go baseline's sources, d136a63, with
# crates/veer-app/tests/gocompat/blackbox_driver.patch; this tree has no Go)
# and start the Rust veer (FORWARD_PERF_BINARY, the PPPoE black box's
# VEER_BINARY).
#
# usage: verify-plugin-release.sh
#   [portable|privileged|flow-churn|core-dataplane|root-tests|stability|performance|wireguard|all]
# (all: every profile but wireguard, which the platform-runtime job runs)
# The CI jobs run parts of three profiles in parallel, the same checks
# split: portable = portable-rust + portable-checks + portable-web,
# core-dataplane = core-dataplane-kernel + core-dataplane-daemon,
# privileged = privileged-plugins + privileged-pppoe + privileged-system,
# root-tests = root-tests 1/2 + root-tests 2/2.
#   verify-plugin-release.sh build <dir>
# builds what the root profiles run once (below), for jobs that run them
# with VEER_GATE_PREBUILT=1 and the paths <dir>/gate.env names.
#
# Root tests run in crates/veer-app/tests/gocompat/netns_wrap.sh, a private
# network and mount namespace with sysfs, cgroup2 and bpffs mounted again,
# /run/netns on a tmpfs and new bridges given a fixed MAC, on CI as on the
# test box. A test that skips fails the gate: Go's `--- SKIP:` lines, the
# Rust tests' `skip:`/`skipped:` lines (libtest's --show-output prints them),
# and every required test must report `--- PASS: <name>` (Go) or
# libtest's summary counting every named test as passed (Rust).
#
# Inputs. The gate builds what it needs with cargo (and go for the
# driver, from the Go baseline go_source.sh materializes: git archive of
# d136a63, fetched when missing, or VEER_GO_SRC); a host without them (the
# test box: no cargo, an old Go) passes prebuilt Linux builds of this tree
# instead:
#   VEER_GATE_APP_TEST         veer-app library test binary
#                              (cargo test --no-run --lib -p veer-app)
#   VEER_GATE_NETSERVICE_TEST  veer-netservice library test binary
#                              (cargo test --no-run --lib -p veer-netservice;
#                              privileged)
#   VEER_GATE_VEER             the daemon (cargo build --release -p veer; the
#                              gate's own build turns LTO off and uses 16
#                              codegen units, the same code built faster)
#   VEER_GATE_GO_DRIVER        the black-box driver (crates/veer-app/tests/
#                              gocompat/go_driver_build.sh: go test -c
#                              ./internal/app of the Go baseline with the
#                              patch, applied through go's -overlay)
#   VEER_GATE_NATIVE_ECHO      the echo example plugin's library (cargo build
#                              --release -p veer-plugin-example-echo)
#   VEER_GATE_PLUGIN_WORKER    the plugin worker of this host (default:
#                              internal/app/pluginworker/<triple>/veer-plugin-worker)
#   VEER_GATE_PREBUILT=1       the tree already holds the core and plugin eBPF
#                              objects and the native plugin libraries (do
#                              not run scripts/build-all-ebpf.sh)
set -eu

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
# shellcheck source=/dev/null
. "$ROOT_DIR/scripts/rust-env.sh"
PROFILE=${1:-portable}
GOCOMPAT="$ROOT_DIR/crates/veer-app/tests/gocompat"
TMP_DIR=
SCRATCH_DIR=
PACKAGE_DIR=
APP_TEST=${VEER_GATE_APP_TEST:-}
NETSERVICE_TEST=${VEER_GATE_NETSERVICE_TEST:-}
VEER=${VEER_GATE_VEER:-}
GO_DRIVER=${VEER_GATE_GO_DRIVER:-}
NATIVE_ECHO=${VEER_GATE_NATIVE_ECHO:-}
EBPF_READY=${VEER_GATE_PREBUILT:-0}

log() {
	printf '\n==> %s\n' "$*"
}

fail() {
	printf 'plugin release gate failed: %s\n' "$*" >&2
	exit 1
}

cleanup() {
	if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
		rm -rf -- "$TMP_DIR"
	fi
	if [ -n "$SCRATCH_DIR" ] && [ -d "$SCRATCH_DIR" ]; then
		rm -rf -- "$SCRATCH_DIR"
	fi
	if [ -n "$PACKAGE_DIR" ] && [ -d "$PACKAGE_DIR" ]; then
		case "$PACKAGE_DIR" in
			"$ROOT_DIR/dist/"*) rm -rf -- "$PACKAGE_DIR" ;;
		esac
	fi
}

trap cleanup EXIT INT TERM

cd "$ROOT_DIR"

require_command() {
	command -v "$1" >/dev/null 2>&1 || fail "required command is unavailable: $1"
}

require_linux_root() {
	[ "$(uname -s)" = "Linux" ] || fail "$PROFILE requires Linux"
	[ "$(id -u)" -eq 0 ] || fail "$PROFILE requires root"
	for command_name in ip clang unshare flock mount ping awk sort python3; do
		require_command "$command_name"
	done
}

new_temp_dir() {
	if [ -z "$TMP_DIR" ]; then
		TMP_DIR=$(mktemp -d "$ROOT_DIR/.veer-plugin-release.XXXXXX")
	fi
	# The wrapper's TMPDIR, kernel state and tool directories: a short path
	# (tests make Unix sockets under TMPDIR, 108 bytes at most).
	if [ -z "$SCRATCH_DIR" ]; then
		SCRATCH_DIR=$(mktemp -d /tmp/veer-gate.XXXXXX)
	fi
}

target_dir() {
	case "${CARGO_TARGET_DIR:-}" in
		'') printf '%s\n' "$ROOT_DIR/target" ;;
		/*) printf '%s\n' "$CARGO_TARGET_DIR" ;;
		*) printf '%s\n' "$ROOT_DIR/$CARGO_TARGET_DIR" ;;
	esac
}

host_triple() {
	case "$(uname -m)" in
		x86_64|amd64) printf '%s\n' x86_64-linux-gnu ;;
		aarch64|arm64) printf '%s\n' aarch64-linux-gnu ;;
		*) printf '%s\n' unsupported ;;
	esac
}

# The core and plugin eBPF objects, the native plugins and the plugin worker
# veer embeds (once per run).
prepare_ebpf() {
	[ "$EBPF_READY" = 1 ] && return 0
	log "build the core and bundled plugin eBPF objects, native plugins and plugin worker"
	sh "$ROOT_DIR/scripts/build-all-ebpf.sh"
	EBPF_READY=1
}

# The library test executable of a package (cargo's JSON messages).
cargo_lib_test_binary() {
	package=$1
	shift
	(cd "$ROOT_DIR" && cargo test --locked --no-run --lib -p "$package" --message-format=json-render-diagnostics "$@") |
		python3 -c 'import json, sys
found = []
for line in sys.stdin:
    try:
        message = json.loads(line)
    except ValueError:
        continue
    if message.get("reason") == "compiler-artifact" and message.get("executable") and message.get("profile", {}).get("test"):
        found.append(message["executable"])
print(found[-1] if found else "")'
}

need_app_test() {
	[ -n "$APP_TEST" ] && return 0
	prepare_ebpf
	log "build the veer-app test binary"
	APP_TEST=$(cargo_lib_test_binary veer-app)
	if [ -z "$APP_TEST" ] || [ ! -x "$APP_TEST" ]; then
		fail "cargo did not report the veer-app test binary"
	fi
}

need_netservice_test() {
	[ -n "$NETSERVICE_TEST" ] && return 0
	log "build the veer-netservice test binary"
	NETSERVICE_TEST=$(cargo_lib_test_binary veer-netservice)
	if [ -z "$NETSERVICE_TEST" ] || [ ! -x "$NETSERVICE_TEST" ]; then
		fail "cargo did not report the veer-netservice test binary"
	fi
}

need_veer() {
	[ -n "$VEER" ] && return 0
	prepare_ebpf
	log "build the Rust veer daemon (release profile without LTO)"
	(cd "$ROOT_DIR" &&
		CARGO_PROFILE_RELEASE_LTO=${CARGO_PROFILE_RELEASE_LTO:-false} \
		CARGO_PROFILE_RELEASE_CODEGEN_UNITS=${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-16} \
			cargo build --locked --release -p veer)
	VEER="$(target_dir)/release/veer"
	[ -x "$VEER" ] || fail "no veer binary at $VEER"
}

need_native_echo() {
	[ -n "$NATIVE_ECHO" ] && return 0
	log "build the native conformance plugin"
	(cd "$ROOT_DIR" && cargo build --locked --release -p veer-plugin-example-echo)
	NATIVE_ECHO="$(target_dir)/release/libnative_echo.so"
	[ -f "$NATIVE_ECHO" ] || fail "no echo plugin library at $NATIVE_ECHO"
}

plugin_worker() {
	printf '%s\n' "${VEER_GATE_PLUGIN_WORKER:-$ROOT_DIR/internal/app/pluginworker/$(host_triple)/veer-plugin-worker}"
}

need_go_driver() {
	if [ -n "$GO_DRIVER" ]; then
		# Go's checks want the embedded objects newer than their sources; an
		# unpacked tree may have them in any order.
		[ "${VEER_GATE_PREBUILT:-0}" != 1 ] || touch "$ROOT_DIR"/internal/app/ebpf/*.o
		return 0
	fi
	prepare_ebpf
	require_command go
	require_command patch
	[ -n "${VEER_GO_SRC:-}" ] || require_command git
	new_temp_dir
	log "build the Go black-box driver (the Go tests that start a daemon)"
	GO_DRIVER="$TMP_DIR/veer-go-driver.test"
	sh "$GOCOMPAT/go_driver_build.sh" "$GO_DRIVER" vet
}

# build <dir>: what the root profiles and scripts/verify-vpn-cores.sh run,
# built once: the eBPF objects, native plugins and worker in the tree, the
# veer-app, veer-netservice and vpn_core test binaries, the daemon, the echo
# plugin and the Go driver, which is vetted too. The test-binary builds,
# the release builds and the driver build run side by side. <dir>/gate.env
# names the binaries (the inputs above, absolute paths: the binaries stay
# where cargo put them) and <dir>/files lists, relative to the checkout,
# everything another checkout of this commit needs to run the profiles
# with VEER_GATE_PREBUILT=1.
run_build() {
	out=${1:-}
	[ -n "$out" ] || fail "usage: $0 build <output directory>"
	for command_name in cargo go git patch python3; do
		require_command "$command_name"
	done
	new_temp_dir
	mkdir -p "$out"
	out=$(CDPATH='' cd -- "$out" && pwd)
	case "$out/" in
		"$ROOT_DIR"/*) ;;
		*) fail "build output directory must be inside $ROOT_DIR" ;;
	esac
	prepare_ebpf

	log "build the test binaries, the daemon with the echo plugin, and the Go driver side by side"
	(
		set -e
		for package in veer-app veer-netservice veer-plugin-vpn-core; do
			binary=$(cargo_lib_test_binary "$package")
			if [ -z "$binary" ] || [ ! -x "$binary" ]; then
				echo "cargo did not report the $package test binary" >&2
				exit 1
			fi
			printf '%s\n' "$binary" >"$TMP_DIR/$package.path"
		done
	) >"$TMP_DIR/build-tests.log" 2>&1 &
	tests_pid=$!
	(
		set -e
		need_veer
		need_native_echo
		printf '%s\n' "$VEER" >"$TMP_DIR/veer.path"
		printf '%s\n' "$NATIVE_ECHO" >"$TMP_DIR/echo.path"
	) >"$TMP_DIR/build-release.log" 2>&1 &
	release_pid=$!
	sh "$GOCOMPAT/go_driver_build.sh" "$out/veer-go-driver.test" vet >"$TMP_DIR/build-driver.log" 2>&1 &
	driver_pid=$!
	failed=
	for part in tests:$tests_pid release:$release_pid driver:$driver_pid; do
		if wait "${part#*:}"; then
			cat "$TMP_DIR/build-${part%%:*}.log"
		else
			cat "$TMP_DIR/build-${part%%:*}.log"
			failed="$failed ${part%%:*}"
		fi
	done
	[ -z "$failed" ] || fail "build failed:$failed"

	app_test=$(cat "$TMP_DIR/veer-app.path")
	veer=$(cat "$TMP_DIR/veer.path")
	driver="$out/veer-go-driver.test"
	cat >"$out/gate.env" <<-ENV
		VEER_GATE_APP_TEST=$app_test
		VEER_GATE_NETSERVICE_TEST=$(cat "$TMP_DIR/veer-netservice.path")
		VEER_GATE_VEER=$veer
		VEER_GATE_NATIVE_ECHO=$(cat "$TMP_DIR/echo.path")
		VEER_GATE_GO_DRIVER=$driver
		VEER_VPN_APP_TEST=$app_test
		VEER_VPN_TEST_BINARY=$driver
		VEER_VPN_PLUGIN_TEST=$(cat "$TMP_DIR/veer-plugin-vpn-core.path")
		FORWARD_PERF_BINARY=$veer
	ENV
	if grep -v "=$ROOT_DIR/" "$out/gate.env" >&2; then
		fail "build outputs above are outside $ROOT_DIR (CARGO_TARGET_DIR?)"
	fi
	{
		sed -n "s|^[A-Z_]*=$ROOT_DIR/||p" "$out/gate.env" | sort -u
		printf '%s\n' "${out#"$ROOT_DIR"/}/gate.env"
		# The eBPF objects, native plugins and worker build-all-ebpf.sh left
		# in the tree (ignored by git).
		git -C "$ROOT_DIR" ls-files --others --ignored --exclude-standard -- \
			internal/app/ebpf internal/app/pluginworker plugins
	} >"$out/files"
	log "build output: $(wc -l <"$out/files" | tr -d ' ') files listed in $out/files"
}

# Runs a command in the private-namespace wrapper; the label names its
# bpffs and scratch directories. --rust adds what the Rust in-process
# tests use (/run/udev masked, a fresh TMPDIR and kernel state directory,
# clang and llvm-strip on PATH), as the per-group runners do.
wrap() {
	tag=$1
	shift
	if [ "$1" = --rust ]; then
		shift
		sh "$GOCOMPAT/netns_wrap.sh" --tag "$tag" --pin-bridges --mask-udev \
			--scratch "$SCRATCH_DIR/tmp-$tag" --state "$SCRATCH_DIR/state-$tag" --clang "$SCRATCH_DIR/tools-$tag" -- "$@"
	else
		sh "$GOCOMPAT/netns_wrap.sh" --tag "$tag" --pin-bridges --clang "$SCRATCH_DIR/tools-$tag" -- "$@"
	fi
}

reject_skips() {
	label=$1
	log_file=$2
	if grep -F -- '--- SKIP:' "$log_file" >/dev/null 2>&1; then
		printf '\nSkipped tests rejected by the release gate:\n' >&2
		grep -F -- '--- SKIP:' "$log_file" >&2 || true
		fail "$label reported a skipped test"
	fi
	if grep -E '^skip(ped)?([: ]|$)' "$log_file" >/dev/null 2>&1; then
		printf '\nSkipped tests rejected by the release gate:\n' >&2
		grep -E '^skip(ped)?([: ]|$)' "$log_file" >&2 || true
		fail "$label reported a skipped test"
	fi
}

run_no_skips() {
	label=$1
	log_file=$2
	shift 2
	log "$label"
	if ! "$@" >"$log_file" 2>&1; then
		cat "$log_file"
		fail "$label"
	fi
	cat "$log_file"
	reject_skips "$label" "$log_file"
}

require_test_pass() {
	log_file=$1
	test_name=$2
	grep -F -- "--- PASS: $test_name" "$log_file" >/dev/null 2>&1 || \
		fail "required test did not pass: $test_name"
}

# Every name must exist (libtest passes an --exact filter that matches
# nothing) and the run's summary must count them all as passed: a test's
# own log lines can split libtest's `test <name> ... ok` line, so the
# names are checked with --list and the passes by the summary (the last
# one: tests that re-run the binary as helpers print theirs first).
require_rust_names() {
	label=$1
	binary=$2
	shift 2
	listed=$("$binary" --list --include-ignored --exact "$@" 2>/dev/null | grep -c ': test$' || true)
	[ "$listed" -eq $# ] || {
		"$binary" --list --include-ignored --exact "$@" 2>/dev/null | grep ': test$' >&2 || true
		fail "$label: $listed of the $# required tests exist in $binary"
	}
}

require_rust_summary() {
	log_file=$1
	count=$2
	summary=$(grep '^test result: ' "$log_file" | tail -n 1)
	case "$summary" in
		"test result: ok. $count passed; 0 failed;"*) ;;
		*) fail "required tests did not all pass ($count expected): ${summary:-no test summary}" ;;
	esac
}

# run_rust <label> <tag> <exact test names> [env...]: the veer-app tests
# (root and unit alike, one at a time) in the wrapper; each must pass, none
# may skip.
run_rust() {
	label=$1
	tag=$2
	names=$3
	shift 3
	need_app_test
	need_native_echo
	[ -x "$(plugin_worker)" ] || fail "no plugin worker at $(plugin_worker) (set VEER_GATE_PLUGIN_WORKER)"
	log_file="$TMP_DIR/$tag.log"
	# shellcheck disable=SC2086
	require_rust_names "$label" "$APP_TEST" $names
	# shellcheck disable=SC2086
	run_no_skips "$label" "$log_file" wrap "$tag" --rust env \
		VEER_REQUIRE_NATIVE_PLUGINS=1 \
		VEER_TEST_REQUIRE_CLANG=1 \
		"VEER_PLUGIN_WORKER=$(plugin_worker)" \
		"VEER_TEST_NATIVE_ECHO=$NATIVE_ECHO" \
		"VEER_TEST_PLUGINS_DIR=$ROOT_DIR/plugins" \
		"$@" \
		"$APP_TEST" --include-ignored --exact --test-threads=1 --show-output $names
	# shellcheck disable=SC2086
	require_rust_summary "$log_file" "$(printf '%s\n' $names | wc -l | tr -d ' ')"
}

# run_driver <label> <tag> <timeout> <Go test names> [env...]: the Go
# originals that drive a daemon, against the Rust veer, in the wrapper.
run_driver() {
	label=$1
	tag=$2
	timeout=$3
	names=$4
	shift 4
	need_go_driver
	need_veer
	log_file="$TMP_DIR/$tag.log"
	pattern="^($(printf '%s' "$names" | tr ' ' '|'))\$"
	(
		cd "$ROOT_DIR/internal/app"
		run_no_skips "$label" "$log_file" wrap "$tag" env "FORWARD_PERF_BINARY=$VEER" "$@" \
			"$GO_DRIVER" -test.v -test.run "$pattern" -test.count=1 -test.timeout="$timeout"
	)
	for name in $names; do
		require_test_pass "$log_file" "$name"
	done
}

# The PPPoE black box with the Rust veer, in the wrapper (VEER_PPPOE_BLACKBOX_SYSTEMD=0:
# a transient systemd unit would start veer in the host's namespaces).
run_pppoe() {
	label=$1
	shift
	need_veer
	log "PPPoE Linux blackbox: $label"
	wrap pppoe env "VEER_BINARY=$VEER" VEER_PPPOE_BLACKBOX_SYSTEMD=0 \
		"VEER_RUNTIME_STATE_DIR=$SCRATCH_DIR/pppoe-kernel-state" "$@" \
		sh "$ROOT_DIR/plugins/pppoe_client/test-blackbox-linux.sh" || fail "PPPoE Linux blackbox: $label"
}

validate_positive_integer() {
	name=$1
	value=$2
	case "$value" in
		''|*[!0-9]*) fail "$name must be a positive integer" ;;
	esac
	[ "$value" -gt 0 ] || fail "$name must be a positive integer"
}

validate_ratio() {
	name=$1
	value=$2
	awk -v value="$value" 'BEGIN { if (value !~ /^[0-9]+([.][0-9]+)?$/ || value <= 0 || value > 1) exit 1 }' || \
		fail "$name must be greater than 0 and no greater than 1"
}

median_file() {
	sort -n "$1" | awk '{ values[NR] = $1 } END { if (NR == 0) exit 1; if (NR % 2) print values[(NR + 1) / 2]; else print (values[NR / 2] + values[NR / 2 + 1]) / 2 }'
}

assert_minimum() {
	label=$1
	value=$2
	minimum=$3
	awk -v value="$value" -v minimum="$minimum" 'BEGIN { if (value < minimum) exit 1 }' || \
		fail "$label median paired ratio $value is below $minimum"
}

# Plugins are native: on Linux build-all-ebpf.sh also builds the worker
# veer embeds and the bundled plugins' libraries (plugins/<id>/lib/),
# before the Rust builds so veer-app embeds real objects.
prepare_portable() {
	if [ "$(uname -s)" = Linux ]; then
		prepare_ebpf
	else
		log "verify prebuilt plugin eBPF objects on non-Linux host"
		for object_path in \
			"$ROOT_DIR/plugins/packet_observer/packet_observer.o" \
			"$ROOT_DIR/plugins/pppoe_client/pppoe_tunnel.o"
		do
			[ -f "$object_path" ] || fail "non-Linux portable gate requires prebuilt object: $object_path"
		done
	fi
}

# The embedded edition's features (scripts/build-edition.sh), as cargo takes
# them for more than one package; without net-api, which build-edition.sh
# adds unless --no-net-api, so these runs cover the build without the
# network API and the workspace's cover the one with it. lan_core turns
# managed-net on; xdp is off, as in build-edition.sh.
EMBEDDED_APP_FEATURES="veer-app/store-fs,veer-app/plugin-wan-core,veer-app/plugin-lan-core,veer-app/plugin-pppoe-client"

# The workspace's Rust tests.
run_portable_rust() {
	for command_name in python3 sh cargo; do
		require_command "$command_name"
	done
	new_temp_dir
	prepare_portable

	# On Linux the tests that run bundled plugins must not skip for want of
	# a worker or library.
	native_required=0
	[ "$(uname -s)" = Linux ] && native_required=1

	log "Rust tests"
	(cd "$ROOT_DIR" && VEER_REQUIRE_NATIVE_PLUGINS=$native_required cargo test --locked --workspace)

	# The trimmed builds (docs/EDITIONS.md): the file store alone and next to
	# SQLite, which its results are compared with, then veer without the
	# panel, the plugin host and SQLite, with three plugins linked in.
	log "Rust tests of the file store"
	(cd "$ROOT_DIR" && cargo test --locked -p veer-store --features store-fs &&
		cargo test --locked -p veer-store --no-default-features --features store-fs)
	# Its eBPF objects are stored as gzip here (build-edition.sh
	# --gzip-ebpf), so the tests that parse them go through the unpacking.
	log "Rust tests of the embedded edition, eBPF objects as gzip"
	(cd "$ROOT_DIR" && VEER_EBPF_GZIP=1 cargo test --locked -p veer-builtin-plugins -p veer-app --lib \
		--test config_fixtures --test linked_keeper --no-default-features --features "$EMBEDDED_APP_FEATURES")
	# With one of the two kinds of user-space processes; the workspace's
	# tests above run with both.
	for part in userspace-forward sites; do
		log "Rust tests of the embedded edition with $part"
		(cd "$ROOT_DIR" && cargo test --locked -p veer-app --lib \
			--no-default-features --features "$EMBEDDED_APP_FEATURES,veer-app/$part")
	done
	# Without lan_core nothing turns managed-net on.
	log "Rust tests of a build without managed networks"
	(cd "$ROOT_DIR" && cargo test --locked -p veer-app --lib \
		--no-default-features --features "veer-app/store-fs,veer-app/plugin-wan-core,veer-app/plugin-pppoe-client")
}

# Lints one build of veer, its tests included: the edition's name, then
# cargo's arguments for its features.
clippy_edition() {
	log "Rust lints: $1"
	shift
	(cd "$ROOT_DIR" && cargo clippy --locked -p veer -p veer-app --lib --bins --tests "$@" -- -D clippy::correctness)
}

# Lints, advisories, the deployment scripts, the SDK and the plugin
# packages. The Go driver is vetted where it is built.
run_portable_checks() {
	for command_name in git python3 sh tar cmp cargo; do
		require_command "$command_name"
	done
	cargo audit --version >/dev/null 2>&1 || fail "required command is unavailable: cargo audit (cargo install --locked cargo-audit)"
	new_temp_dir
	prepare_portable

	# Clippy's correctness group fails the gate; the other groups and
	# rustc's warnings are reported (phase4.md §10: the baseline for -D
	# warnings still needs the workspace's clippy counts).
	log "Rust lints"
	(cd "$ROOT_DIR" && cargo clippy --locked --workspace --all-targets -- -D clippy::correctness)
	# Every combination of the user-space processes has to compile, tests
	# included (docs/EDITIONS.md); the workspace above has both.
	clippy_edition "embedded" --no-default-features --features "$EMBEDDED_APP_FEATURES"
	for parts in userspace-forward sites userspace-forward,veer-app/sites; do
		clippy_edition "embedded with $parts" --no-default-features --features "$EMBEDDED_APP_FEATURES,veer-app/$parts"
	done
	clippy_edition "full without userspace-forward, sites, xdp and managed-net" --no-default-features \
		--features veer-app/webui,veer-app/plugin-host,veer-app/store-sqlite

	log "Rust dependency advisories"
	(cd "$ROOT_DIR" && cargo audit)

	log "deployment platform scripts"
	sh "$ROOT_DIR/scripts/verify-platform-support.sh"
	python3 "$ROOT_DIR/scripts/verify-platform-behavior.py"
	python3 "$ROOT_DIR/scripts/verify-deploy-config-policy.py"
	sh "$ROOT_DIR/scripts/clean-dev-artifacts.sh" --dry-run

	log "build Veer conformance binary"
	exe=
	case "$(uname -s)" in
		MINGW* | MSYS* | CYGWIN*) exe=.exe ;;
	esac
	(cd "$ROOT_DIR" && cargo build --locked -p veer)
	verify_binary="$TMP_DIR/veer-plugin-verify$exe"
	cp "$(target_dir)/debug/veer$exe" "$verify_binary"

	log "SDK contract"
	"$verify_binary" plugin contract --check "$ROOT_DIR/sdk/plugin/api-contract.json"

	log "deterministic plugin SDK package"
	sdk_archive_a="$TMP_DIR/veer-plugin-sdk-a.tar.gz"
	sdk_archive_b="$TMP_DIR/veer-plugin-sdk-b.tar.gz"
	VEER_PLUGIN_SDK_OUTPUT="$sdk_archive_a" sh "$ROOT_DIR/scripts/package-plugin-sdk.sh"
	VEER_PLUGIN_SDK_OUTPUT="$sdk_archive_b" sh "$ROOT_DIR/scripts/package-plugin-sdk.sh"
	cmp "$sdk_archive_a" "$sdk_archive_b" || fail "plugin SDK package is not deterministic"
	sdk_extract="$TMP_DIR/plugin-sdk-extract"
	mkdir -p "$sdk_extract"
	tar -xzf "$sdk_archive_a" -C "$sdk_extract"
	test -f "$sdk_extract/veer-plugin-sdk/sdk-manifest.json" || fail "plugin SDK manifest is missing"
	test -f "$sdk_extract/veer-plugin-sdk/sdk/native/include/veer_plugin.h" || fail "plugin SDK C ABI header is missing"
	test -f "$sdk_extract/veer-plugin-sdk/sdk/native/rust/veer-plugin/Cargo.toml" || fail "plugin SDK Rust crate is missing"
	test -f "$sdk_extract/veer-plugin-sdk/sdk/native/build-plugin.sh" || fail "plugin SDK library build script is missing"
	grep -q "^MIT License" "$sdk_extract/veer-plugin-sdk/LICENSE" || fail "plugin SDK does not carry its own MIT license"
	test -f "$sdk_extract/veer-plugin-sdk/LICENSES/GPL-2.0-only.txt" || fail "plugin SDK lacks the license of veer_kfuncs.h"
	for document in AGENTS.md docs/PLUGIN-AI.md docs/PLUGIN.md docs/PLUGIN.zh-CN.md; do
		test -f "$sdk_extract/veer-plugin-sdk/$document" || fail "plugin SDK document is missing: $document"
	done
	sdk_crate="$sdk_extract/veer-plugin-sdk/sdk/native/rust/veer-plugin"
	# The scaffolds build their library for this runner only.
	VEER_PLUGIN_NATIVE_TARGETS=x86_64-linux-gnu
	export VEER_PLUGIN_NATIVE_TARGETS
	test -f "$sdk_extract/veer-plugin-sdk/plugins/include/veer_plugin_helpers.h" || fail "plugin SDK eBPF helper is missing"
	test -f "$sdk_extract/veer-plugin-sdk/sdk/plugin/templates/plugin-ci.yml" || fail "plugin SDK CI template is missing"
	scaffold="$TMP_DIR/plugin-sdk-scaffold"
	"$verify_binary" plugin init --id release_gate --kind pipeline --directory "$scaffold" \
		--sdk-include "$sdk_extract/veer-plugin-sdk/plugins/include" --sdk-crate "$sdk_crate"
	VEER_BIN="$verify_binary" \
		sh "$sdk_extract/veer-plugin-sdk/sdk/plugin/ci/verify.sh" "$scaffold"
	prebuilt_scaffold="$TMP_DIR/plugin-sdk-prebuilt-scaffold"
	cp -R "$scaffold" "$prebuilt_scaffold"
	rm -f "$prebuilt_scaffold/main.bpf.c"
	VEER_BIN="$verify_binary" \
		sh "$sdk_extract/veer-plugin-sdk/sdk/plugin/ci/verify.sh" "$prebuilt_scaffold"
	control_scaffold="$TMP_DIR/plugin-sdk-control-scaffold"
	"$verify_binary" plugin init --id release_control --kind control --directory "$control_scaffold" --sdk-crate "$sdk_crate"
	VEER_BIN="$verify_binary" \
		sh "$sdk_extract/veer-plugin-sdk/sdk/plugin/ci/verify.sh" "$control_scaffold"
	ui_scaffold="$TMP_DIR/plugin-sdk-ui-scaffold"
	# As docs/PLUGIN-AI.md says: in the SDK's directory init finds the crate.
	(cd "$sdk_extract/veer-plugin-sdk" && "$verify_binary" plugin init --id release_ui --kind ui --directory "$ui_scaffold")
	VEER_BIN="$verify_binary" \
		sh "$sdk_extract/veer-plugin-sdk/sdk/plugin/ci/verify.sh" "$ui_scaffold"

	for target_arch in amd64 arm64; do
		log "plugin conformance for linux/$target_arch"
		VEER_PLUGIN_VERIFY_BINARY="$verify_binary" \
		VEER_PLUGIN_VERIFY_OS=linux \
		VEER_PLUGIN_VERIFY_ARCH="$target_arch" \
		VEER_PLUGIN_VERIFY_KERNEL=6.6.0 \
			sh "$ROOT_DIR/scripts/verify-plugin-manifests.sh"
	done

	log "stable plugin package round trip"
	PACKAGE_DIR="$ROOT_DIR/dist/.veer-plugin-release-$$"
	VEER_PLUGIN_PACKAGE_SKIP_BUILD=1 \
	VEER_PLUGIN_PACKAGE_DIR="$PACKAGE_DIR" \
		sh "$ROOT_DIR/scripts/package-plugins.sh"
}

# The WebUI and bundled plugin UI tests and the SDK's TypeScript declarations.
run_portable_web() {
	for command_name in node npm npx; do
		require_command "$command_name"
	done

	log "WebUI Node tests"
	(cd "$ROOT_DIR" && node --test internal/app/web_test/*.test.js)

	log "bundled plugin Node tests"
	(cd "$ROOT_DIR" && node --test plugins/*/test-*.test.js)

	# The browser tests serve internal/app/web with mocked API answers
	# (internal/app/web_e2e/server.cjs); they start no daemon.
	log "WebUI browser tests"
	(cd "$ROOT_DIR" && npm run test:web:e2e)

	log "plugin SDK WebUI TypeScript declarations"
	(cd "$ROOT_DIR" && npx --yes --package typescript@5.9.3 tsc \
		--noEmit --strict --skipLibCheck false --target ES2022 --moduleResolution node \
		sdk/plugin/webui.d.ts)
}

run_portable() {
	run_portable_rust
	run_portable_checks
	run_portable_web
}

require_privileged() {
	require_linux_root
	for command_name in nft tc tcpdump wg ethtool pppoe-server pppd iperf3; do
		require_command "$command_name"
	done
	new_temp_dir
}

# The in-process plugin tests and the network service stop.
run_privileged_plugins() {
	require_privileged
	need_app_test
	need_netservice_test

	# Go's privileged pattern, in-process tests (Go -> Rust, phase4.md §6-§9;
	# Go's TestNativePlugin.* is every native plugin test).
	privileged_rust='
		plugin_native_engine::tests::native_plugin_library_hash_is_verified
		plugin_native_engine::tests::native_plugin_manifest_registers_surface
		plugin_native_manifest::tests::native_plugin_manifest_validation
		plugin_native_engine::tests::linux::native_plugin_registers_surface_from_manifest
		plugin_native_engine::tests::linux::native_plugin_local_crypto_calls_match_host
		plugin_native_engine::tests::linux::native_plugin_local_link_calls_match_host
		plugin_native_engine::tests::linux::native_plugin_local_l2_udp_calls_match_host
		plugin_native_engine::tests::linux::root_native_plugin_local_l2_frames_match_host
		plugin_native_engine::tests::linux::native_plugin_local_udp_matches_host
		plugin_native_engine::tests::linux::native_plugin_query_and_host_calls
		plugin_native_engine::tests::linux::native_plugin_reconcile_reaches_instance
		plugin_native_engine::tests::linux::native_plugin_handler_errors
		plugin_native_engine::tests::linux::native_plugin_panic_restarts_instance
		plugin_native_engine::tests::linux::native_plugin_crash_demotes_shared_plugin
		plugin_native_engine::tests::linux::native_plugin_timeout_kills_worker
		plugin_native_engine::tests::linux::native_plugin_post_delivers_wake
		plugin_native_engine::tests::linux::native_plugin_dispatch_runs_on_its_own_instance
		plugin_native_engine::tests::linux::native_plugin_timer_fires
		plugin_native_engine::tests::linux::native_plugin_worker_timer_fires_in_the_worker
		plugin_native_engine::tests::linux::a_worker_timer_that_is_always_due_leaves_the_host_its_turn
		plugin_native_engine::tests::linux::the_host_gets_its_turn_between_two_worker_timers
		plugin_native_engine::tests::linux::native_plugin_message_latency
		plugin_native_engine::tests::linux::native_plugin_event_latency
		plugin_native_engine::tests::linux::native_plugin_raw_exchange_latency
		plugin_control_runtime::tests::host_isolation_loads_relative_control_modules_in_main_and_worker
		plugin_services::tests::host_isolation_brokers_typed_service_discovery_and_call
		plugin_host_sandbox_linux::tests::root_cleanup_orphan_plugin_host_cgroups
		plugin_control_netns_linux::tests::root_linux_plugin_scoped_namespace_network_apis
		egress_nat::integration_linux_tests::root_egress_nat_tc_active_tcp_refreshes_both_flow_entries
		egress_nat::integration_linux_tests::root_egress_nat_tc_next_hop_cache_follows_neighbour_change
		egress_nat::integration_linux_tests::root_egress_nat_tc_full_cone_syn_retry_keeps_nat_port
		plugin_control_net_linux::tests::root_plugin_net_policy_provider_linux_integration
		plugin_control_runtime::integration_linux_tests::root_plugin_net_policy_transactions_linux_integration
		plugin_control_net_linux::tests::root_plugin_multipath_route_linux_integration
		plugin_control_netns_linux::tests::root_plugin_namespace_tuntap_linux_integration
		plugin_control_netns_linux::tests::root_plugin_namespace_tuntap_crash_recovery_linux_integration
		plugin_control_net_journal::linux_tests::root_plugin_net_transaction_crash_recovery_linux_integration
		plugin_control_runtime::integration_linux_tests::root_plugin_wan_core_linux_integration
		plugin_control_runtime::integration_linux_tests::root_plugin_vtolocal_linux_integration
		plugin_control_runtime::integration_linux_tests::root_plugin_lan_core_linux_integration
		plugin_control_runtime::integration_linux_tests::root_plugin_action_apply_persists_and_repairs_wan_core
		plugin_control_runtime::integration_linux_tests::root_plugin_action_apply_persists_and_repairs_vtolocal
		plugin_control_runtime::integration_linux_tests::root_plugin_action_apply_persists_and_repairs_lan_core
		plugin_control_runtime::integration_linux_tests::root_plugin_lan_core_resolves_wan_core_status_linux_integration
		plugin_control_net_linux::tests::root_plugin_control_net_ensure_veth_rejects_mismatched_existing_peers
		plugin_control_net_linux::tests::root_owned_link_mac_is_stable
		plugin_control_net_linux::tests::root_plugin_control_net_ensure_macvlan
		plugin_control_net_linux::tests::root_plugin_control_net_set_gso
		plugin_control_net_linux::tests::root_plugin_control_net_addr_replace_idempotent
		plugin_dataplane_linux::tests::root_plugin_dataplane_runtime_attaches_tc_observe_plugin
		ipv6_assignment_runtime_linux::tests::root_plugin_ipv6_assignment_plan_linux_integration
		ipv6_assignment_runtime_linux::tests::pve::root_pve_firewall_guests_get_routes_and_router_advertisements
		ipv6_assignment_runtime_linux::tests::pve::root_pve_port_bridge_is_found_behind_the_firewall
		ipv6_assignment_runtime_linux::tests::pve::root_pve_firewall_bridges_do_not_answer_for_the_gateway
		ipv6_assignment_runtime_linux::tests::pve::root_pve_repair_leaves_a_starting_guest_to_proxmox
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_chains_pre_forward_plugin
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_preserves_declared_map_across_object_upgrade
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_migrates_state_map_and_rolls_back_to_preserved_source
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_ipv6_post_apply_forwards_traffic
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_packet_metadata_across_plugins_dual_stack
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_attaches_explicit_interface_without_rules
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_attaches_explicit_egress_interface_without_rules
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_reconcile_plugins_bootstraps_explicit_interface_without_rules
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_no_rule_post_lookup_plugin_attaches_with_core_disabled
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_no_rule_pre_core_plugin_can_drop_traffic
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_scopes_hooks_per_interface
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_no_rule_pre_core_plugin_can_redirect_between_interfaces
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_chains_post_lookup_plugin
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_chains_post_reply_plugin
		kernel_plugin_pipeline_linux::tests::root::root_kernel_plugin_pipeline_runtime_persists_reply_flow_snapshot_state
		kernel_plugin_xdp_linux::tests::root::root_kernel_xdp_plugin_pipeline_chain_hot_update_and_conflict
		kernel_plugin_xdp_linux::tests::root::root_kernel_xdp_plugin_pipeline_recovers_orphan_after_sigkill
		kernel_plugin_xdp_linux::tests::root::root_kernel_xdp_plugin_pipeline_hot_restart_hands_off_in_place
		kernel_plugin_xdp_tc_fallback_linux::tests::root::root_kernel_xdp_plugin_tc_fallback_runs_ahead_of_core
		kernel_plugin_xdp_tc_fallback_linux::tests::root::root_kernel_xdp_plugin_tc_fallback_hot_restart_hands_off_in_place
		kernel_plugin_xdp_tc_fallback_linux::tests::root::root_kernel_xdp_plugin_tc_egress_attaches_on_bound_interfaces
		kernel_plugin_xdp_tc_fallback_linux::tests::root::root_kernel_xdp_plugin_tc_egress_beside_native_xdp
		kernel_plugin_xdp_tc_fallback_linux::tests::root::root_kernel_xdp_plugin_tc_egress_hot_restart_hands_off_in_place
		kernel_plugin_xdp_linux::tests::root_pin_kernel_hot_restart_tail_calls_keeps_chain_after_last_fd
		plugin_map_handoff_linux::tests::root_plugin_map_handoff_keeps_preserved_maps
		plugin_map_handoff_linux::tests::root_plugin_map_handoff_skips_maps_that_do_not_match_their_record
		plugin_map_handoff_linux::tests::root_plugin_map_handoff_needs_hot_restart
		kernel_plugin_xdp_linux::tests::root_sync_kernel_plugin_configs_write_bank_before_header
		plugin_dataplane_linux::tests::root_kernel_netfilter_plugin_pipeline_integration
		plugin_dataplane_linux::tests::root_kernel_netfilter_plugin_priority_integration
		plugin_dataplane_linux::tests::root_kernel_netfilter_plugin_namespace_recreate_integration
		plugin_dataplane_linux::tests::root_kernel_netfilter_plugin_initial_missing_namespace_recovers_integration
		kernel_plugin_xdp_linux::tests::root::root_ordered_kernel_runtime_chains_xdp_into_tc_plugin'
	run_rust "privileged plugin integration" privileged "$privileged_rust"

	# Stopping DHCPv4, DHCPv6 and RA must leave other descriptors alone, and
	# they hear only what is sent to them, in their own network. The tests
	# make their own links in the wrapper's namespace.
	set -- tests::linux::services_stop_promptly_without_closing_foreign_descriptors \
		tests::linux::packet_listener_hears_only_what_its_interface_receives \
		tests::linux::tagged_requests_of_other_vlans_are_not_heard
	netservice_log="$TMP_DIR/netservice-privileged.log"
	require_rust_names "privileged network services" "$NETSERVICE_TEST" "$@"
	run_no_skips "privileged network services" "$netservice_log" \
		wrap netservice --rust env VEER_RUN_NETSERVICE_PRIVILEGED_TESTS=1 \
		"$NETSERVICE_TEST" --ignored --exact --show-output --test-threads=1 "$@"
	require_rust_summary "$netservice_log" $#
}

# The PPPoE black box: data (with the LAN's DHCPv4 lease), the firewall below
# the session, the flow cache, IPv6, the timer fence and a steady state that
# writes nothing.
run_privileged_pppoe() {
	require_privileged
	run_pppoe "IPv4 data and manual redial" VEER_PPPOE_BLACKBOX_SECONDS=8
	run_pppoe "data through the firewall on the Ethernet port" VEER_PPPOE_BLACKBOX_SECONDS=2 VEER_PPPOE_BLACKBOX_FIREWALL=1
	run_pppoe "LAN data through the TC flow cache" VEER_PPPOE_BLACKBOX_SECONDS=4 VEER_PPPOE_BLACKBOX_FLOW_CACHE=1
	run_pppoe "IPv6 data" VEER_PPPOE_BLACKBOX_SECONDS=4 VEER_PPPOE_BLACKBOX_TEST_IPV6=1
	run_pppoe "timer fence" VEER_PPPOE_BLACKBOX_RUN_IPERF=0 VEER_PPPOE_BLACKBOX_TEST_TIMER_FENCE=1
	# A router's WAN boundary, PPPoE keepalive and LAN at rest write nothing.
	run_pppoe "steady state" VEER_PPPOE_BLACKBOX_RUN_IPERF=0 VEER_PPPOE_BLACKBOX_LAN_TRAFFIC=0 VEER_PPPOE_BLACKBOX_STEADY_SECONDS=30
}

# The firewall system and coexistence tests, then PPPoE's automatic redial.
run_privileged_system() {
	require_privileged

	# The firewall next to Veer forwards, the XDP engine, plugin disable and a
	# broken object, connection tracking, and alongside vpn_core.
	run_driver "firewall plugin system and coexistence against the Rust daemon" firewall 10m \
		'TestFirewallSystemPortForwardAllowlist TestFirewallSystemFlowCacheUnaffected TestFirewallSystemXDPEnginePinning TestFirewallSystemDisableDetaches TestFirewallSystemBrokenObjectFailsOpen TestFirewallSystemConnectionTracking TestFirewallCoexistVPNCore' \
		FORWARD_RUN_PLUGIN_INTEGRATION_TEST=1

	run_pppoe "automatic redial" VEER_PPPOE_BLACKBOX_RUN_IPERF=0 VEER_PPPOE_BLACKBOX_TEST_AUTO_REDIAL=1
}

run_privileged() {
	run_privileged_plugins
	run_privileged_pppoe
	run_privileged_system
}

run_flow_churn() {
	require_linux_root
	for command_name in bridge mount mountpoint tc; do
		require_command "$command_name"
	done
	new_temp_dir

	flow_churn_rust='
		kernel_runtime_retry::tests::collect_prepared_kernel_rule_flow_purge_targets_handles_worst_case_reply_attachment_churn
		kernel_runtime_retry::tests::collect_prepared_kernel_rule_flow_purge_targets_ignores_reply_attachment_ordering
		kernel_runtime_retry::tests::collect_prepared_kernel_rule_flow_purge_targets_scopes_multiple_rules_and_members
		kernel_runtime_retry::tests::collect_prepared_kernel_rule_flow_purge_targets_scopes_removed_or_reparented_reply_attachment
		kernel_runtime_retry::tests::collect_prepared_kernel_rule_flow_purge_targets_uses_full_revision_for_contract_changes
		kernel_runtime_retry::tests::collect_prepared_kernel_rule_flow_purge_targets_uses_old_revision
		kernel_flow_purge_retry_linux::tests::kernel_flow_purge_retry_state_retains_failed_targets_and_unions_new_targets
		kernel_flow_purge_retry_linux::tests::kernel_flow_purge_retry_state_coalesces_covered_scoped_targets
		kernel_runtime_stats_linux::tests::root_kernel_flow_prune_preserves_refresh_after_scan_start
		kernel_runtime_linux::tests::kernel_flow_matches_purge_targets_scopes_interface_and_revision
		kernel_runtime_linux::tests::kernel_flow_matches_interface_scoped_purge_target_rejects_covered_and_invalid_targets
		kernel_runtime_linux::tests::kernel_flow_purge_session_identity_requires_full_nat_and_nonzero_session
		kernel_runtime_stats_linux::tests::root_purge_scopes_transparent_bridge_member_without_deleting_parent
		kernel_runtime_stats_linux::tests::root_purge_scopes_interface_across_tc_banks_and_families
		kernel_runtime_stats_linux::tests::root_purge_handles_mixed_scoped_and_full_revision_targets
		kernel_runtime_stats_linux::tests::root_purge_does_not_pair_zero_session_full_nat_entries
		core_dataplane_test_support::tests::tc_rule_mutation_map_id_from_fd_info_follows_go
		kernel_tc_flow_cache_linux::root_tests::root_port_forward_tc_flow_cache_serves_established_tcp'
	run_rust "kernel flow purge and port forward flow cache" flow-churn "$flow_churn_rust"

	# A daemon under guest, rule and network churn with hot restarts, while
	# the diagnostics page polls: no failed request, no stalled shutdown, no
	# descriptor growth (the Rust daemon has no goroutines to count:
	# blackbox_driver.patch).
	run_driver "daemon churn soak against the Rust daemon" churn 15m TestDaemonChurnSoak \
		FORWARD_RUN_CHURN_SOAK_TEST=1 FORWARD_CHURN_SOAK_RESTART_CYCLES=10 FORWARD_CHURN_SOAK_LEAK_CYCLES=10
}

require_core_dataplane() {
	require_linux_root
	for command_name in bridge mount mountpoint tc; do
		require_command "$command_name"
	done
	new_temp_dir
}

# The in-process tests: bundled plugins on the dataplane, then the core's
# traffic through both engines, flow cache, fragments, map layouts and
# hairpin.
run_core_dataplane_kernel() {
	require_core_dataplane

	# Go's plugin_tests, in-process.
	plugin_rust='
		plugin_dataplane_reconcile_linux::tests::root_plugin_direct_tc_incremental_reconcile
		plugin_dataplane_reconcile_linux::tests::root_plugin_direct_tc_cleanup_retains_failures
		kernel_plugin_xdp_linux::tests::root::root_plugin_xdp_detach_ownership_linux_integration
		plugin_ebpf_maps_linux::tests::root_plugin_map_transaction_rejects_lru_before_mutation
		plugin_control_l2_linux::pppoe_mss_tests::root_bundled_pppoe_mss_clamp_linux
		plugin_control_l2_linux::pppoe_mss_tests::root_pppoe_upload_shows_the_queue_its_ip_header
		plugin_control_net_linux::tests::root_plugin_control_net_ensure_veth_rejects_mismatched_existing_peers
		plugin_control_net_linux::tests::root_owned_link_mac_is_stable
		plugin_control_runtime::integration_linux_tests::root_plugin_wan_core_linux_integration
		plugin_control_runtime::integration_linux_tests::root_plugin_net_policy_transactions_linux_integration
		plugin_control_net_journal::linux_tests::root_plugin_net_recovery_interface_faults
		plugin_control_net_journal::linux_tests::root_plugin_net_transaction_crash_recovery_linux_integration
		plugin_control_net_linux::tests::root_plugin_control_net_addr_replace_idempotent
		plugin_firewall_prog_linux_tests::firewall_map_keys_match_compiler
		plugin_firewall_prog_linux_tests::ext::firewall_ext_map_keys_match_compiler
		plugin_firewall_prog_linux_tests::root_firewall_program_verdicts
		plugin_firewall_prog_linux_tests::root_firewall_program_without_config_passes
		plugin_firewall_prog_linux_tests::root_firewall_program_syn_limit
		plugin_firewall_prog_linux_tests::ext::root_firewall_program_protocols_and_catch_all
		plugin_firewall_prog_linux_tests::ext::root_firewall_program_baseline
		plugin_firewall_prog_linux_tests::ext::root_firewall_program_sets
		plugin_firewall_prog_linux_tests::ext::root_firewall_program_new_only
		plugin_firewall_prog_linux_tests::ext::root_firewall_program_connection_tracking'
	run_rust "bundled plugin recovery, direct TC updates and PPPoE MSS handling" bundled-dataplane "$plugin_rust"

	# Go's core_tests, those that need no daemon (the others are
	# core-dataplane-daemon's).
	core_rust='
		kernel_runtime_linux::tests::root_load_embedded_kernel_collections_smoke
		kernel_runtime_linux::tests::kernel_preparers_reject_port_truncation
		kernel_runtime_xdp_linux::tests::xdp_preparer_rejects_port_truncation
		kernel_tc_flow_cache_linux::root_tests::root_tc_flow_cache_serves_only_matching_packets
		kernel_tc_flow_cache_linux::root_tests::root_egress_nat_tc_flow_cache_serves_established_tcp
		kernel_tc_flow_cache_linux::root_tests::root_egress_nat_tc_flow_cache_skips_plugin_hooked_interface
		kernel_tc_flow_cache_linux::root_tests::root_egress_nat_tc_flow_cache_yields_to_hook_added_mid_stream
		kernel_tc_flow_cache_linux::tests::root_tc_reply_dispatch_ignores_flow_entry_of_another_flow
		kernel_tc_fragment_linux::tests::root_tc_later_fragments_follow_their_first_fragment
		kernel_runtime_map_layout_copy_linux::tests::root_kernel_map_layout_copy_copies_then_catches_up
		hot_restart_check::tests::root_plan_layout_copies_moves_listed_prefixes_out_of_replacements
		hot_restart_check::tests::root_hot_restart_engine_check_live_listed_value_growth_is_copied
		kernel_tc_flow_cache_linux::root_tests::root_tc_flow_cache_v6_serves_only_matching_packets
		kernel_runtime_xdp_linux::tests::root_xdp_generic_offload_targets_find_the_peer_in_its_namespace
		kernel_hairpin_linux::integration_tests::root_kernel_tc_hairpin_reaches_forward_from_guest
		egress_nat::integration_linux_tests::root_egress_nat_tc_leaves_transparent_proxy_replies_to_the_host
		kernel_bridge_neighbor_keepalive_linux::tests::root_bridge_neighbor_keepalive_keeps_guests_learned
		core_dataplane_traffic_root_tests::root_xdp_full_nat_and_transparent_forwards_side_by_side
		core_dataplane_traffic_root_tests::root_xdp_full_nat_stops_with_its_rule_and_returns_with_it
		core_dataplane_traffic_root_tests::root_ipv6_forwards_carry_tcp_and_udp_on_both_engines
		core_dataplane_traffic_root_tests::root_tc_ipv6_port_range_reaches_the_port_of_the_same_offset
		core_dataplane_traffic_root_tests::root_stray_acks_open_no_flow_on_either_engine
		core_dataplane_traffic_root_tests::root_tc_connection_ends_with_its_rule_and_only_with_it
		core_dataplane_traffic_root_tests::root_tc_connection_outlives_other_ports_of_its_bridge
		core_dataplane_traffic_root_tests::root_egress_nat_tc_translates_tcp_udp_and_icmp
		core_dataplane_traffic_root_tests::root_egress_nat_xdp_translates_tcp_and_udp
		core_dataplane_traffic_root_tests::root_egress_nat_udp_mapping_follows_the_nat_type
		core_dataplane_traffic_root_tests::root_egress_nat_connection_survives_a_forged_reset
		core_dataplane_traffic_root_tests::root_full_cone_connections_do_not_end_with_a_neighbour
		core_dataplane_traffic_root_tests::root_egress_nat_leaves_the_frames_of_a_vlan_alone
		core_dataplane_traffic_root_tests::root_egress_nat_tc_clients_learn_the_uplink_mtu'
	run_rust "core TC/XDP traffic, flow cache, fragments, map layouts and hairpin" core-dataplane "$core_rust"
}

# The tests that start a daemon: the firewall plugin, then the core's: which
# of two overlapping NAT items a guest uses, and the ways to reach a rule from
# the host, a guest and outside.
run_core_dataplane_daemon() {
	require_core_dataplane
	run_driver "firewall plugin integration against the Rust daemon" firewall-integration 10m \
		TestFirewallPluginLinuxIntegration FORWARD_RUN_PLUGIN_INTEGRATION_TEST=1 FORWARD_RUN_PLUGIN_DATAPLANE_TEST=1
	run_driver "core NAT overrides and loopback matrix against the Rust daemon" core 20m \
		'TestEgressNATTCSubsetOverridesIntegration TestLoopbackAccessMatrix' \
		FORWARD_RUN_EGRESS_NAT_TEST=1
}

run_core_dataplane() {
	run_core_dataplane_kernel
	run_core_dataplane_daemon
}

# The root tests that need more than this gate gives them, which are run by
# hand: the first two the veer_kfuncs module (VEER_RUN_KFUNCS_TESTS), the
# third a delegated cgroup of its own, the fourth accounts it makes on the
# host (VEER_RUN_SYSTEM_ACCOUNT_TEST); the others are the Rust half of a
# comparison with the Go daemon and do nothing without the other half.
root_tests_by_hand='
	kernel_tc_flow_cache_linux::root_tests::root_bridge_kfunc_follows_vlan_filtering_and_spanning_tree_ports
	kernel_tc_flow_cache_linux::root_tests::root_bridge_kfunc_tags_replies_for_a_vlan_device_on_the_bridge
	plugin_host_sandbox_linux::tests::root_delegated_cgroup_with_handed_over_workers
	system_accounts::tests::integration::root_system_account_login_linux_integration
	kernel_plugin_xdp_linux::live_tests::root_kernel_plugin_live
	kernel_runtime_hotrestart_linux::tests::handoff::root_hot_restart_interop_with_go
	plugin_control_net_journal::linux_tests::root_journal_interop
	plugin_control_net_linux::tests::root_live_admin_sequence_matches_go
	plugin_host_preflight::tests::root_plugin_host_feature_availability_matches_go
	procmgr_workers::live_tests::root_live_go_rust_userspace_hand_off'

# root-tests [part/parts]: every ignored root_ test of veer-app that no
# script here (scripts/verify-*) names, so a new one runs without being added
# anywhere. Parts take turns over the sorted names.
run_root_tests() {
	require_core_dataplane
	require_command ethtool
	need_app_test
	part=${1:-1/1}
	case "$part" in
		[1-9]/[1-9]) ;;
		*) fail "root-tests takes part/parts, as in 1/2" ;;
	esac
	# shellcheck disable=SC2086
	require_rust_names "root tests run by hand" "$APP_TEST" $root_tests_by_hand
	grep -ho '[a-z0-9_:]*::root_[a-z0-9_]*' "$ROOT_DIR"/scripts/verify-*.sh "$ROOT_DIR"/scripts/verify-*.py | sort -u >"$TMP_DIR/root-named"
	"$APP_TEST" --list --ignored | sed -n 's/^\(.*::root_[a-z0-9_]*\): test$/\1/p' | sort -u >"$TMP_DIR/root-all"
	remaining=$(comm -23 "$TMP_DIR/root-all" "$TMP_DIR/root-named" |
		awk -v part="${part%/*}" -v parts="${part#*/}" 'NR % parts == part % parts')
	[ -n "$remaining" ] || fail "no root tests left for part $part"
	run_rust "root tests no other gate names, part $part" "root-tests-${part%/*}" "$remaining"
}

# The WireGuard WAN and core NAT test of the platform-runtime job (the Go
# test drives a daemon through its API: the Rust veer).
run_wireguard() {
	require_linux_root
	for command_name in wg tc sysctl; do
		require_command "$command_name"
	done
	new_temp_dir
	run_driver "WireGuard WAN and core NAT against the Rust daemon" wireguard 5m TestVPNWireGuardLinuxIntegration \
		VEER_RUN_WIREGUARD_TESTS=1
}

run_stability() {
	require_linux_root
	new_temp_dir
	seconds=${VEER_PLUGIN_RELEASE_STABILITY_SECONDS:-120}
	validate_positive_integer VEER_PLUGIN_RELEASE_STABILITY_SECONDS "$seconds"
	[ "$seconds" -ge 120 ] || fail "release stability duration must be at least 120 seconds"

	run_driver "TC plugin long-flow and new-flow stability (${seconds}s) against the Rust daemon" stability 20m \
		TestDataplanePluginPipelineStability \
		FORWARD_RUN_PLUGIN_STABILITY_TEST=1 \
		FORWARD_PLUGIN_STABILITY_SECONDS="$seconds" \
		FORWARD_PLUGIN_STABILITY_LONG_CONNECTIONS=64 \
		FORWARD_PLUGIN_STABILITY_LONG_ACTIVE=16 \
		FORWARD_PLUGIN_STABILITY_NEW_CONNECTIONS=32 \
		FORWARD_PLUGIN_STABILITY_NEW_CONCURRENCY=8 \
		FORWARD_PLUGIN_STABILITY_NEW_INTERVAL_MS=500 \
		FORWARD_PERF_BYTES_PER_CONN=1048576 \
		FORWARD_PERF_WARMUP_BYTES_PER_CONN=65536 \
		FORWARD_PERF_IO_CHUNK_BYTES=16384
}

record_tc_sample() {
	profile=$1
	plugins_enabled=$2
	plugin_count=$3
	workload=$4
	result_file="$TMP_DIR/tc-${profile}.values"
	log_file="$TMP_DIR/tc-${profile}-${sample_round}.log"
	pipeline_enabled=0
	if [ "$plugin_count" -gt 0 ]; then
		pipeline_enabled=1
	fi

	if ! (cd "$ROOT_DIR/internal/app" && wrap perf env \
		FORWARD_RUN_PERF_TEST=1 \
		FORWARD_PERF_BINARY="$VEER" \
		FORWARD_PERF_PLUGIN_SOURCE_DIR="$ROOT_DIR/plugins/packet_observer" \
		FORWARD_PERF_MODES=tc \
		FORWARD_PERF_PROTOCOL=tcp \
		FORWARD_PERF_TCP_MODE=echo \
		FORWARD_PERF_CONNECTIONS=64 \
		FORWARD_PERF_CONCURRENCY=16 \
		FORWARD_PERF_BYTES_PER_CONN=1048576 \
		FORWARD_PERF_IO_CHUNK_BYTES=16384 \
		FORWARD_PERF_WARMUP_CONNECTIONS=8 \
		FORWARD_PERF_WARMUP_BYTES_PER_CONN=65536 \
		FORWARD_PERF_STEADY_SECONDS="$perf_steady_seconds" \
		FORWARD_PERF_PLUGINS_ENABLED="$plugins_enabled" \
		FORWARD_PERF_PLUGIN_PIPELINE="$pipeline_enabled" \
		FORWARD_PERF_PLUGIN_PIPELINE_COUNT="$plugin_count" \
		FORWARD_PERF_PLUGIN_WORKLOAD="$workload" \
		"$GO_DRIVER" -test.v -test.run '^TestDataplanePerfMatrix$' -test.count=1 -test.timeout=10m) \
		>"$log_file" 2>&1
	then
		cat "$log_file"
		fail "TC performance sample $profile/$sample_round"
	fi
	if grep -F -- '--- SKIP:' "$log_file" >/dev/null 2>&1; then
		cat "$log_file"
		fail "TC performance sample $profile/$sample_round was skipped"
	fi
	value=$(sed -n 's/.*tc payload=\([0-9][0-9.]*\) MiB\/s.*/\1/p' "$log_file" | tail -n 1)
	[ -n "$value" ] || {
		cat "$log_file"
		fail "TC performance sample $profile/$sample_round has no throughput result"
	}
	printf '%s\n' "$value" >>"$result_file"
	printf 'TC sample profile=%s round=%s throughput=%s MiB/s\n' "$profile" "$sample_round" "$value"
}

record_tc_pair() {
	pair_profile=$1
	pair_plugins_enabled=$2
	pair_plugin_count=$3
	pair_workload=$4
	pair_baseline_profile="${pair_profile}_baseline"

	if [ $(((sample_round + pair_index) % 2)) -eq 0 ]; then
		record_tc_sample "$pair_baseline_profile" 0 0 noop
		record_tc_sample "$pair_profile" "$pair_plugins_enabled" "$pair_plugin_count" "$pair_workload"
	else
		record_tc_sample "$pair_profile" "$pair_plugins_enabled" "$pair_plugin_count" "$pair_workload"
		record_tc_sample "$pair_baseline_profile" 0 0 noop
	fi

	pair_baseline=$(tail -n 1 "$TMP_DIR/tc-${pair_baseline_profile}.values")
	pair_value=$(tail -n 1 "$TMP_DIR/tc-${pair_profile}.values")
	pair_ratio=$(awk -v value="$pair_value" -v baseline="$pair_baseline" 'BEGIN { printf "%.6f", value / baseline }')
	printf '%s\n' "$pair_ratio" >>"$TMP_DIR/tc-${pair_profile}.ratios"
	printf 'TC pair profile=%s round=%s baseline=%s throughput=%s ratio=%s\n' \
		"$pair_profile" "$sample_round" "$pair_baseline" "$pair_value" "$pair_ratio"
	pair_index=$((pair_index + 1))
}

run_tc_performance() {
	need_go_driver
	need_veer
	for profile in enabled noop observer firewall noop2 noop4 noop8; do
		: >"$TMP_DIR/tc-${profile}.values"
		: >"$TMP_DIR/tc-${profile}_baseline.values"
		: >"$TMP_DIR/tc-${profile}.ratios"
	done

	sample_round=1
	while [ "$sample_round" -le "$perf_samples" ]; do
		log "TC plugin performance round $sample_round/$perf_samples"
		pair_index=0
		if [ $((sample_round % 2)) -eq 1 ]; then
			record_tc_pair enabled 1 0 noop
			record_tc_pair noop 1 1 noop
			record_tc_pair observer 1 1 observer
			record_tc_pair firewall 1 1 firewall
			record_tc_pair noop2 1 2 noop
			record_tc_pair noop4 1 4 noop
			record_tc_pair noop8 1 8 noop
		else
			record_tc_pair noop8 1 8 noop
			record_tc_pair noop4 1 4 noop
			record_tc_pair noop2 1 2 noop
			record_tc_pair firewall 1 1 firewall
			record_tc_pair observer 1 1 observer
			record_tc_pair noop 1 1 noop
			record_tc_pair enabled 1 0 noop
		fi
		sample_round=$((sample_round + 1))
	done

	printf '\nTC paired performance medians:\n'
	for profile in enabled noop observer firewall noop2 noop4 noop8; do
		baseline=$(median_file "$TMP_DIR/tc-${profile}_baseline.values") || fail "calculate TC $profile baseline median"
		value=$(median_file "$TMP_DIR/tc-${profile}.values") || fail "calculate TC $profile median"
		ratio=$(median_file "$TMP_DIR/tc-${profile}.ratios") || fail "calculate TC $profile paired ratio median"
		printf '  %-9s baseline=%10s MiB/s  profile=%10s MiB/s  paired_ratio=%s\n' "$profile" "$baseline" "$value" "$ratio"
		case "$profile" in
			enabled) assert_minimum "TC enabled without hooks" "$ratio" "$perf_nohook_ratio" ;;
			noop|observer|firewall) assert_minimum "TC $profile" "$ratio" "$perf_hook_ratio" ;;
			*) assert_minimum "TC $profile" "$ratio" "$perf_curve_ratio" ;;
		esac
	done
}

# Collects the kernel's ns/op of each case of a Rust benchmark port's lines
# (`<Benchmark>/<case>\t<repeat>\t<ns> ns/op (kernel)\t...`) into
# $TMP_DIR/<prefix><case>.values.
collect_benchmark_values() {
	awk -v pattern="$2" '
		$0 ~ pattern {
			name = $1
			sub(/^.*\//, "", name)
			for (i = 1; i + 2 <= NF; i++) if ($(i + 1) == "ns/op" && $(i + 2) == "(kernel)") print $i >> (out "/" prefix name ".values")
		}
	' out="$TMP_DIR" prefix="$3" "$1"
}

run_xdp_performance() {
	# BenchmarkKernelXDPPluginChain's port prints the kernel's ns/op per case
	# (a fixed repeat, VEER_XDP_PLUGIN_BENCH_REPEAT); three runs, medians as
	# the Go gate's -count=3.
	xdp_test=kernel_plugin_xdp_linux::tests::root::root_benchmark_kernel_xdp_plugin_chain
	for xdp_round in 1 2 3; do
		run_rust "XDP plugin dispatcher benchmark ($xdp_round/3)" "xdp-benchmark-$xdp_round" "$xdp_test"
		collect_benchmark_values "$TMP_DIR/xdp-benchmark-$xdp_round.log" '^BenchmarkKernelXDPPluginChain/' xdp-
	done

	plain=$(median_file "$TMP_DIR/xdp-plain_pass.values") || fail "missing XDP plain benchmark"
	zero=$(median_file "$TMP_DIR/xdp-dispatcher_0_plugins.values") || fail "missing XDP zero-hook benchmark"
	zero_overhead=$(awk -v zero="$zero" -v plain="$plain" 'BEGIN { printf "%.4f", zero - plain }')
	printf '\nXDP performance medians: plain=%s ns dispatcher0=%s ns overhead=%s ns\n' "$plain" "$zero" "$zero_overhead"
	awk -v overhead="$zero_overhead" -v maximum="$xdp_zero_max_ns" 'BEGIN { if (overhead > maximum) exit 1 }' || \
		fail "XDP zero-hook dispatcher overhead ${zero_overhead}ns exceeds ${xdp_zero_max_ns}ns"

	for count in 1 2 4 8; do
		value=$(median_file "$TMP_DIR/xdp-dispatcher_${count}_plugins.values") || fail "missing XDP ${count}-hook benchmark"
		per_hook=$(awk -v value="$value" -v zero="$zero" -v count="$count" 'BEGIN { printf "%.4f", (value - zero) / count }')
		printf '  hooks=%s median=%s ns incremental=%s ns/hook\n' "$count" "$value" "$per_hook"
		awk -v value="$per_hook" -v maximum="$xdp_hook_max_ns" 'BEGIN { if (value > maximum) exit 1 }' || \
			fail "XDP ${count}-hook incremental cost ${per_hook}ns exceeds ${xdp_hook_max_ns}ns/hook"
	done

	# The firewall benchmarks' ports, three runs. The stages benchmark's
	# reverse-path cases look routes up: a dummy interface with a default
	# route through it and forwarding on, in the wrapper's namespace (a
	# case without VEER_FIREWALL_BENCH_IFINDEX prints a skip, which fails).
	firewall_tests='plugin_firewall_prog_linux_tests::bench::root_benchmark_firewall_program plugin_firewall_prog_linux_tests::bench::root_benchmark_firewall_program_stages'
	for firewall_round in 1 2 3; do
		# shellcheck disable=SC2016 # the inner shell expands them
		run_rust "XDP firewall plugin per-packet benchmark ($firewall_round/3)" "xdp-firewall-benchmark-$firewall_round" "$firewall_tests" \
			sh -c 'ip link add fwbench0 type dummy && ip link set fwbench0 up && ip route add default dev fwbench0 &&
				sysctl -qw net.ipv4.ip_forward=1 &&
				VEER_FIREWALL_BENCH_IFINDEX=$(cat /sys/class/net/fwbench0/ifindex) && export VEER_FIREWALL_BENCH_IFINDEX && exec "$@"' sh
		collect_benchmark_values "$TMP_DIR/xdp-firewall-benchmark-$firewall_round.log" '^BenchmarkFirewallProgram(Stages)?/' xdp-firewall-
	done

	printf '\nXDP firewall per-packet medians (limit %s ns):\n' "$xdp_firewall_max_ns"
	for case_name in not_loaded unprotected_port_v4 allowed_source_v4 dropped_source_v4 trusted_source_v4 \
		allowed_source_v6 dropped_source_v6 vlan_allowed_source_v4 limited_established_v4 limited_syn_v4 \
		base_unprotected_v4 ct_on_unprotected_v4 ct_established_v4 ct_established_v6 ct_untracked_drop_v4 catchall_no_ct_drop_v4 \
		blocklist_pass_v4 blocklist_drop_v4 blocklist_pass_v6 bogon_pass_v4 bogon_drop_v4 bad_flags_pass_v4 \
		urpf_strict_pass_v4 urpf_loose_pass_v4 icmp_allowed_v4 icmp_dropped_v4 source_set_allowed_v4 \
		egress_ct_off egress_tracked_v4 egress_untracked_ack_v4
	do
		value=$(median_file "$TMP_DIR/xdp-firewall-${case_name}.values") || fail "missing XDP firewall ${case_name} benchmark"
		printf '  %-22s median=%s ns/packet\n' "$case_name" "$value"
		awk -v value="$value" -v maximum="$xdp_firewall_max_ns" 'BEGIN { if (value > maximum) exit 1 }' || \
			fail "XDP firewall ${case_name} median ${value}ns exceeds ${xdp_firewall_max_ns}ns"
	done
}

run_netfilter_performance() {
	run_rust "Netfilter plugin performance" netfilter-performance \
		plugin_dataplane_linux::tests::root_kernel_netfilter_plugin_performance \
		VEER_RUN_NETFILTER_PLUGIN_PERF=1 VEER_NETFILTER_PLUGIN_MIN_RATIO="$netfilter_hook_ratio"
}

# Forwarding through a Veer port forward with the firewall attached, paired
# with adjacent baselines. On veth any native XDP program costs most of bulk
# TCP (the veth copies every skb), so TCP is judged against a bare XDP_PASS
# program (*_vs_noop). On a veth without native XDP the firewall runs its tc
# fallback, which must keep bulk TCP close to the baseline; generic mode is a
# regression guard, not a target.
run_firewall_dataplane_performance() {
	require_command nft
	require_command ethtool
	fw_native=${VEER_PLUGIN_RELEASE_FIREWALL_NATIVE_RATIO:-0.95}
	fw_protected=${VEER_PLUGIN_RELEASE_FIREWALL_PROTECTED_RATIO:-0.93}
	fw_veth=${VEER_PLUGIN_RELEASE_FIREWALL_VETH_RATIO:-0.88}
	fw_tc=${VEER_PLUGIN_RELEASE_FIREWALL_TC_RATIO:-0.85}
	fw_generic=${VEER_PLUGIN_RELEASE_FIREWALL_GENERIC_RATIO:-0.45}
	validate_ratio VEER_PLUGIN_RELEASE_FIREWALL_NATIVE_RATIO "$fw_native"
	validate_ratio VEER_PLUGIN_RELEASE_FIREWALL_PROTECTED_RATIO "$fw_protected"
	validate_ratio VEER_PLUGIN_RELEASE_FIREWALL_VETH_RATIO "$fw_veth"
	validate_ratio VEER_PLUGIN_RELEASE_FIREWALL_TC_RATIO "$fw_tc"
	validate_ratio VEER_PLUGIN_RELEASE_FIREWALL_GENERIC_RATIO "$fw_generic"
	run_driver "Firewall plugin forwarding throughput against the Rust daemon" firewall-throughput 60m TestFirewallPluginThroughput \
		VEER_RUN_FIREWALL_PERF=1 VEER_FIREWALL_PERF_PLUGIN_DIR="$ROOT_DIR/plugins/firewall" \
		VEER_FIREWALL_PERF_ROUNDS="$perf_samples" VEER_FIREWALL_PERF_SECONDS="$perf_steady_seconds" \
		VEER_FIREWALL_PERF_MIN_RATIOS="udp_native_unprotected=$fw_native,udp_native_protected=$fw_protected,tcp_native_unprotected_vs_noop=$fw_veth,tcp_native_protected_vs_noop=$fw_veth,tcp_tc_unprotected=$fw_tc,udp_tc_unprotected=$fw_protected,tcp_generic_unprotected=$fw_generic"
	run_driver "Firewall plugin SYN flood against the Rust daemon" firewall-syn-flood 30m TestFirewallPluginSYNFlood \
		VEER_RUN_FIREWALL_PERF=1 VEER_FIREWALL_PERF_PLUGIN_DIR="$ROOT_DIR/plugins/firewall" \
		VEER_FIREWALL_PERF_ROUNDS="$perf_samples"
	run_driver "Firewall plugin established-connection flood against the Rust daemon" firewall-established-flood 30m TestFirewallPluginEstablishedFlood \
		VEER_RUN_FIREWALL_PERF=1 VEER_FIREWALL_PERF_PLUGIN_DIR="$ROOT_DIR/plugins/firewall" \
		VEER_FIREWALL_PERF_ROUNDS="$perf_samples"
}

run_performance() {
	require_linux_root
	require_command iperf3
	new_temp_dir
	perf_samples=${VEER_PLUGIN_RELEASE_PERF_SAMPLES:-3}
	perf_steady_seconds=${VEER_PLUGIN_RELEASE_PERF_SECONDS:-6}
	perf_nohook_ratio=${VEER_PLUGIN_RELEASE_PERF_NOHOOK_RATIO:-0.95}
	perf_hook_ratio=${VEER_PLUGIN_RELEASE_PERF_HOOK_RATIO:-0.90}
	perf_curve_ratio=${VEER_PLUGIN_RELEASE_PERF_CURVE_RATIO:-0.80}
	xdp_zero_max_ns=${VEER_PLUGIN_RELEASE_XDP_ZERO_MAX_NS:-30}
	xdp_hook_max_ns=${VEER_PLUGIN_RELEASE_XDP_HOOK_MAX_NS:-75}
	xdp_firewall_max_ns=${VEER_PLUGIN_RELEASE_XDP_FIREWALL_MAX_NS:-1000}
	netfilter_hook_ratio=${VEER_PLUGIN_RELEASE_NETFILTER_RATIO:-0.80}
	validate_positive_integer VEER_PLUGIN_RELEASE_PERF_SAMPLES "$perf_samples"
	validate_positive_integer VEER_PLUGIN_RELEASE_PERF_SECONDS "$perf_steady_seconds"
	validate_ratio VEER_PLUGIN_RELEASE_NETFILTER_RATIO "$netfilter_hook_ratio"
	[ "$perf_samples" -ge 3 ] || fail "performance gate requires at least three samples"
	[ $((perf_samples % 2)) -eq 1 ] || fail "performance sample count must be odd"
	[ "$perf_steady_seconds" -ge 5 ] || fail "performance sample duration must be at least five seconds"

	# VEER_PLUGIN_RELEASE_PERF_PARTS (default "tc xdp netfilter firewall")
	# runs a subset, for a host that can hold only some of them.
	for part in ${VEER_PLUGIN_RELEASE_PERF_PARTS:-tc xdp netfilter firewall}; do
		case "$part" in
			tc) run_tc_performance ;;
			xdp) run_xdp_performance ;;
			netfilter) run_netfilter_performance ;;
			firewall) run_firewall_dataplane_performance ;;
			*) fail "unknown performance part: $part" ;;
		esac
	done
}

case "$PROFILE" in
	portable)
		run_portable
		;;
	portable-rust)
		run_portable_rust
		;;
	portable-checks)
		run_portable_checks
		;;
	portable-web)
		run_portable_web
		;;
	privileged)
		run_privileged
		;;
	privileged-plugins)
		run_privileged_plugins
		;;
	privileged-pppoe)
		run_privileged_pppoe
		;;
	privileged-system)
		run_privileged_system
		;;
	flow-churn)
		run_flow_churn
		;;
	core-dataplane)
		run_core_dataplane
		;;
	core-dataplane-kernel)
		run_core_dataplane_kernel
		;;
	core-dataplane-daemon)
		run_core_dataplane_daemon
		;;
	root-tests)
		run_root_tests "${2:-}"
		;;
	build)
		run_build "${2:-}"
		;;
	stability)
		run_stability
		;;
	wireguard)
		run_wireguard
		;;
	performance)
		run_performance
		;;
	all)
		run_portable
		run_privileged
		run_flow_churn
		run_core_dataplane
		run_root_tests
		run_stability
		run_performance
		;;
	*)
		printf 'usage: %s [portable|privileged|flow-churn|core-dataplane|root-tests|stability|performance|wireguard|all]\n' "$0" >&2
		printf '       %s [portable-rust|portable-checks|portable-web|privileged-plugins|privileged-pppoe|privileged-system|core-dataplane-kernel|core-dataplane-daemon|root-tests PART/PARTS]\n' "$0" >&2
		printf '       %s build <dir>\n' "$0" >&2
		exit 2
		;;
esac

log "plugin release gate passed: $PROFILE"
