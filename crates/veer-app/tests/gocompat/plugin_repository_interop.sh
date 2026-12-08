#!/bin/sh
# Repositories across implementations (group 3c-13): a repository published
# by one side's `veer plugin repository` is added, refreshed and installed
# from by either side's package manager, and that manager state (metadata
# cache included) is refreshed again by either side. For each publisher,
# the four consumer/refresher pairings must leave the same masked dumps.
#
# usage: plugin_repository_interop.sh <go test binary> <rust lib test binary> <work dir>
#
#   <go test binary>  built with `go test -c` in a scratch Go baseline tree
#                     (go_source.sh) holding zz_riir_plugin_repository_fixture_test.go
#                     (plugin_repository_fixture_test.go.txt)
#   <rust lib test binary> the veer-app lib test executable (cargo test --no-run)
#   <work dir>        a new, empty directory
#
# Windows (Git Bash) or Linux; pass native absolute paths.
set -eu
GO_BIN=$1
RUST_BIN=$2
WORK=$3

run() { # impl step dir result
	if [ "$1" = go ]; then
		RIIR_REPOSITORY_INTEROP_STEP=$2 RIIR_REPOSITORY_INTEROP_DIR=$3 RIIR_REPOSITORY_INTEROP_RESULT=$4 \
			"$GO_BIN" -test.run '^TestRIIRPluginRepositoryInterop$' -test.count=1 >"$4.log" 2>&1 || { cat "$4.log"; return 1; }
		grep -q '^PASS' "$4.log" || { cat "$4.log"; return 1; }
	else
		VEER_TEST_REPOSITORY_INTEROP_STEP=$2 VEER_TEST_REPOSITORY_INTEROP_DIR=$3 VEER_TEST_REPOSITORY_INTEROP_RESULT=$4 \
			"$RUST_BIN" --ignored --exact plugin_repository::fixture_tests::riir_repository_interop --test-threads=1 >"$4.log" 2>&1 || { cat "$4.log"; return 1; }
		grep -q 'test result: ok. 1 passed' "$4.log" || { cat "$4.log"; return 1; }
	fi
}

failed=0
for publisher in go rust; do
	base=$WORK/published-$publisher
	mkdir -p "$base"
	run $publisher publish "$base" "$base/publish.json"
	for consumer in go rust; do
		for refresher in go rust; do
			dir=$WORK/$publisher-$consumer-$refresher
			mkdir -p "$dir/client"
			cp -r "$base/workspace" "$dir/workspace"
			run $consumer consume "$dir" "$dir/consume.json"
			run $refresher refresh "$dir" "$dir/refresh.json"
		done
	done
	for pair in go-rust rust-go rust-rust; do
		for result in consume refresh; do
			if ! cmp -s "$WORK/$publisher-go-go/$result.json" "$WORK/$publisher-$pair/$result.json"; then
				echo "DIFF publisher=$publisher $pair $result"
				diff "$WORK/$publisher-go-go/$result.json" "$WORK/$publisher-$pair/$result.json" | head -40 || true
				failed=1
			fi
		done
	done
	echo "publisher $publisher: $(grep -c ':' "$WORK/$publisher-go-go/refresh.json") refresh dump lines, 4 pairings compared"
done
[ $failed = 0 ] && echo "all pairings identical"
exit $failed
