#!/bin/sh
# The API corpus of groups 3d-2 and 3d-3 (tests/fixtures/api/cases.json,
# profiles "core" and "plugins") validates against the host's interfaces. This runs it in a
# private network namespace holding a fixed set of links, the same for Go
# and Rust, with a private mount namespace (/run/netns tmpfs, its own
# bpffs). Linux, as root; the host's network is not touched.
#
# usage:
#   api_core_netns.sh go <go test binary> <cases.json> <results.jsonl>
#       Go writes the results (the first line records the host data); the
#       fixture plugins of the "plugins" profile are read from plugins.json
#       next to cases.json.
#   api_core_netns.sh rust <rust lib test binary> [<rust results file>]
#       Rust compares against its embedded results.jsonl, reading the
#       namespace's links instead of the recorded host data. With
#       RIIR_API_GO_RESULTS=<results.jsonl> it compares against that Go
#       output instead: a veer_kfuncs build against the results of a Go
#       binary built with -tags veer_kfuncs.
#
# The Go binary: GOOS=linux CGO_ENABLED=0 GOTOOLCHAIN=go1.26.11 go test -c
# in a scratch riir-go-baseline checkout holding
# zz_riir_api_fixture_test.go (api_server_fixture_test.go.txt). Pass
# absolute paths.
set -eu
if [ "${RIIR_API_NETNS_INNER:-}" != 1 ]; then
	exec flock /root/.veer-fw.lock unshare --net --mount env RIIR_API_NETNS_INNER=1 sh "$0" "$@"
fi
mount --make-rprivate /
mkdir -p /run/netns
mount -t tmpfs tmpfs /run/netns
BPFFS=/dev/shm/bpffs-api-core-$$
mkdir -p "$BPFFS"
mount -t bpf bpf "$BPFFS"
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
status=0
case "$1" in
go)
	env RIIR_API_CASES="$3" RIIR_API_RESULTS="$4" "$2" -test.run '^TestRIIRAPIFixtures$' -test.count=1 -test.v || status=$?
	;;
rust)
	if [ $# -ge 3 ]; then
		env RIIR_API_REAL_HOST=1 RIIR_API_RUST_RESULTS="$3" "$2" --exact api::fixture_tests::api_fixture_corpus_matches_go --test-threads=1 || status=$?
	else
		env RIIR_API_REAL_HOST=1 "$2" --exact api::fixture_tests::api_fixture_corpus_matches_go --test-threads=1 || status=$?
	fi
	;;
*)
	echo "usage: $0 go|rust ..." >&2
	status=2
	;;
esac
umount "$BPFFS"
rmdir "$BPFFS"
exit $status
