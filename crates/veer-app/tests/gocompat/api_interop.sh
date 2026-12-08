#!/bin/sh
# The management API across implementations (group 3d-2a):
#  - sessions: a session (cookie + CSRF) minted by one side is used (and one
#    logged out) by either side and then checked for revocation, idle
#    refresh and expiry by either side, on the same key file, database and
#    account files: all eight mint/use/expire pairings must report the same
#    statuses, refusal reasons, bodies and auth log lines;
#  - TLS: the self-signed certificate one side generated is loaded (not
#    replaced) and served by the other, over HTTP/2 and HTTP/1.1 by ALPN,
#    with the plain-HTTP guard on the same port: all four pairings must
#    report the same, with the generator's fingerprint;
#  - shutdown: a connection without a request, an idle keep-alive one and
#    a request in flight, reported by each side alone (must be identical).
#
# usage: api_interop.sh <go test binary> <rust lib test binary> <work dir>
#
#   <go test binary>  built with `go test -c` in a scratch Go baseline tree
#                     (go_source.sh) holding zz_riir_api_fixture_test.go
#                     (api_server_fixture_test.go.txt), GOTOOLCHAIN=go1.26.11
#   <rust lib test binary> the veer-app lib test executable (cargo test --no-run)
#   <work dir>        a new, empty directory
#
# Windows (Git Bash) or Linux; loopback only; pass native absolute paths.
set -eu
GO_BIN=$1
RUST_BIN=$2
WORK=$3

go_run() { # test-name env...
	name=$1
	shift
	env "$@" "$GO_BIN" -test.run "^$name\$" -test.count=1 >"$WORK/last.log" 2>&1 || { cat "$WORK/last.log"; return 1; }
	grep -q '^PASS' "$WORK/last.log" || { cat "$WORK/last.log"; return 1; }
}

rust_run() { # test-name env...
	name=$1
	shift
	env "$@" "$RUST_BIN" --ignored --exact "api::fixture_tests::$name" --test-threads=1 >"$WORK/last.log" 2>&1 || { cat "$WORK/last.log"; return 1; }
	grep -q 'test result: ok. 1 passed' "$WORK/last.log" || { cat "$WORK/last.log"; return 1; }
}

auth_step() { # impl step dir result
	if [ "$1" = go ]; then
		go_run TestRIIRAPIAuthInterop RIIR_API_INTEROP_STEP=$2 RIIR_API_INTEROP_DIR=$3 RIIR_API_INTEROP_RESULT=$4
	else
		rust_run riir_api_auth_interop VEER_TEST_API_INTEROP_STEP=$2 VEER_TEST_API_INTEROP_DIR=$3 VEER_TEST_API_INTEROP_RESULT=$4
	fi
}

tls_step() { # impl step dir result
	if [ "$1" = go ]; then
		go_run TestRIIRAPITLSInterop RIIR_API_TLS_STEP=$2 RIIR_API_TLS_DIR=$3 RIIR_API_TLS_RESULT=$4
	else
		rust_run riir_api_tls_interop VEER_TEST_API_TLS_STEP=$2 VEER_TEST_API_TLS_DIR=$3 VEER_TEST_API_TLS_RESULT=$4
	fi
}

failed=0
for minter in go rust; do
	for user in go rust; do
		for expirer in go rust; do
			dir=$WORK/auth-$minter-$user-$expirer
			mkdir -p "$dir"
			auth_step $minter mint "$dir" "$dir/mint.txt"
			auth_step $user use "$dir" "$dir/use.txt"
			auth_step $expirer expire "$dir" "$dir/expire.txt"
		done
	done
done
for pair in go-go-rust go-rust-go go-rust-rust rust-go-go rust-go-rust rust-rust-go rust-rust-rust; do
	if ! cmp -s "$WORK/auth-go-go-go/expire.txt" "$WORK/auth-$pair/expire.txt"; then
		echo "DIFF sessions $pair"
		diff "$WORK/auth-go-go-go/expire.txt" "$WORK/auth-$pair/expire.txt" | head -40 || true
		failed=1
	fi
done
echo "sessions: $(wc -l <"$WORK/auth-go-go-go/expire.txt") report lines, 8 mint/use/expire pairings compared"

for generator in go rust; do
	gen=$WORK/tls-gen-$generator
	mkdir -p "$gen"
	tls_step $generator generate "$gen" "$gen/generate.txt"
	fp=$(sed -n 's/^generated //p' "$gen/generate.txt")
	for server in go rust; do
		dir=$WORK/tls-$generator-$server
		cp -r "$gen" "$dir"
		tls_step $server serve "$dir" "$dir/serve.txt"
		grep -q "^file $fp served $fp same true" "$dir/serve.txt" || { echo "TLS $generator -> $server: served certificate is not the generated one"; cat "$dir/serve.txt"; failed=1; }
		sed "s/$fp/<fp>/g" "$dir/serve.txt" >"$dir/serve.masked"
	done
done
for pair in go-rust rust-go rust-rust; do
	if ! cmp -s "$WORK/tls-go-go/serve.masked" "$WORK/tls-$pair/serve.masked"; then
		echo "DIFF tls $pair"
		diff "$WORK/tls-go-go/serve.masked" "$WORK/tls-$pair/serve.masked" || true
		failed=1
	fi
done
echo "tls: 4 generator/server pairings compared"

go_run TestRIIRAPIShutdown RIIR_API_SHUTDOWN_RESULT="$WORK/shutdown-go.txt"
rust_run riir_api_shutdown VEER_TEST_API_SHUTDOWN_RESULT="$WORK/shutdown-rust.txt"
if ! cmp -s "$WORK/shutdown-go.txt" "$WORK/shutdown-rust.txt"; then
	echo "DIFF shutdown"
	diff "$WORK/shutdown-go.txt" "$WORK/shutdown-rust.txt" || true
	failed=1
fi
echo "shutdown: $(wc -l <"$WORK/shutdown-go.txt") lines compared"

[ $failed = 0 ] && echo "all pairings identical"
exit $failed
