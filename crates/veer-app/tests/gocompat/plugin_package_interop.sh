#!/bin/sh
# Package state across implementations (group 3c-12): for every scenario of
# plugin_package_interop_test.go.txt, the four writer/recoverer pairings
# (Go/Go, Go/Rust, Rust/Go, Rust/Rust) must leave the same masked state.
#
# usage: plugin_package_interop.sh <go test binary> <rust lib test binary> <archives json> <work dir>
#
#   <go test binary>    built with `go test -c` in a scratch Go baseline tree
#                       (go_source.sh) holding zz_riir_plugin_package_fixture_test.go
#                       and zz_riir_plugin_package_interop_test.go (the .go.txt files)
#   <rust lib test binary> the veer-app lib test executable (cargo test --no-run)
#   <archives json>     crates/veer-app/tests/fixtures/plugin_package/stage-archives.json
#   <work dir>          a new, empty directory (each pairing gets its own state)
#
# Windows (Git Bash) or Linux; pass native absolute paths.
set -eu
GO_BIN=$1
RUST_BIN=$2
ARCHIVES=$3
WORK=$4
SCENARIOS="probation_update stage_apply tx_prepared tx_old_moved tx_new_moved tx_runtime_prepared tx_runtime_applied
batch_prepared batch_sources_applying batch_sources_applied batch_runtime_preparing batch_runtime_prepared batch_runtime_applied
group_probation trust_rotation uninstall_purge startup_unclean"

run() { # impl step scenario state result
	if [ "$1" = go ]; then
		RIIR_PACKAGE_STATE=$4 RIIR_PACKAGE_STEP=$2 RIIR_PACKAGE_SCENARIO=$3 RIIR_PACKAGE_RESULT=$5 RIIR_PACKAGE_ARCHIVES=$ARCHIVES \
			"$GO_BIN" -test.run '^TestRIIRPluginPackageStateInterop$' -test.count=1 >"$4.$2.log" 2>&1 || { cat "$4.$2.log"; return 1; }
		grep -q '^PASS' "$4.$2.log" || { cat "$4.$2.log"; return 1; }
	else
		VEER_TEST_PACKAGE_STATE=$4 VEER_TEST_PACKAGE_STEP=$2 VEER_TEST_PACKAGE_SCENARIO=$3 VEER_TEST_PACKAGE_RESULT=$5 \
			"$RUST_BIN" --ignored --exact plugin_package_trust::interop_tests::riir_package_state_interop --test-threads=1 >"$4.$2.log" 2>&1 || { cat "$4.$2.log"; return 1; }
		grep -q 'test result: ok. 1 passed' "$4.$2.log" || { cat "$4.$2.log"; return 1; }
	fi
}

failed=0
for scenario in $SCENARIOS; do
	for writer in go rust; do
		for recoverer in go rust; do
			state=$WORK/$scenario-$writer-$recoverer
			mkdir -p "$state"
			run $writer write "$scenario" "$state" "$state.json"
			run $recoverer recover "$scenario" "$state" "$state.json"
		done
	done
	ref=$WORK/$scenario-go-go.json
	for pair in go-rust rust-go rust-rust; do
		if ! cmp -s "$ref" "$WORK/$scenario-$pair.json"; then
			echo "DIFF $scenario $pair"
			diff "$ref" "$WORK/$scenario-$pair.json" | head -40 || true
			failed=1
		fi
	done
	echo "$scenario: $(grep -c '"path"' "$ref") paths, 4 pairings compared"
done
[ $failed = 0 ] && echo "all scenarios identical in all four pairings"
exit $failed
