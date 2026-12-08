#!/bin/sh
# Wire parity of the Rust netlink layer with vishvananda/netlink v1.3.1.
#
# Runs the Go and the Rust netlink scripts (nlparity.go.txt and the test
# netlink::tests::parity::parity_script) as root, each in a fresh network
# namespace with an nlmon device capturing every netlink message, and diffs
# what they print. Then compare the requests on the Windows host:
#   python reqs.py go.pcap > go.req; python reqs.py rust.pcap > rust.req
#   diff go.req rust.req
# Expected differences: Go sends garbage in the ndmsg padding and in the
# genl reserved field, Rust zeros (2 of 70 requests, 2026-11-25, 6.12).
#
# Setup in /dev/shm/riir-nl: nlparity-go (copy nlparity.go.txt to main.go
# and go.mod.txt to go.mod with the Go baseline's go.sum, `git show
# d136a63:go.sum` (see crates/veer-app/tests/gocompat/go_source.sh), then
# GOOS=linux CGO_ENABLED=0 go build -o nlparity-go) and veer_sys_test (the veer-sys
# unit test binary for x86_64-unknown-linux-gnu). Hold the test box flock.
set -e
cd /dev/shm/riir-nl
capture() {
	name=$1
	shift
	unshare -n sh -c '
		name=$1; shift
		ip link add nlmon0 type nlmon
		ip link set nlmon0 up
		tcpdump -i nlmon0 -U -s 0 -w "$name.pcap" >/dev/null 2>&1 &
		tp=$!
		sleep 1
		"$@" >"$name.raw" 2>&1 || true
		sleep 1
		kill -INT $tp
		wait $tp || true
	' sh "$name" "$@"
}
capture go ./nlparity-go
capture rust env VEER_NL_PARITY_NETNS=1 ./veer_sys_test --ignored --exact netlink::tests::parity::parity_script --nocapture --test-threads=1
# Kernel-chosen MAC addresses (and the link-local addresses made from
# them) differ between runs; everything else must match.
norm() {
	grep -E '^[a-z0-9-]+ ["{\[0-9]' "$1" | grep -v '^running ' |
		sed -E 's/"hw":"([0-9a-f]{2}:){5}[0-9a-f]{2}"/"hw":"MAC"/g; s/fe80::[0-9a-f:]+\/64/fe80::LL\/64/g; s/33:33:ff:[0-9a-f:]+/33:33:ff:MAC/g' | sort
}
norm go.raw >go.out
norm rust.raw >rust.out
wc -l go.out rust.out
diff go.out rust.out && echo SAME-OUTPUT || true
