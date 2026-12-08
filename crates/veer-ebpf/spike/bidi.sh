#!/bin/sh
# bidi.sh: TestRIIRBidirectionalHotRestart (zz_riir_spike_linux_test.go.txt)
# from the minimal tree: Go daemon -> Rust takeover -> Go daemon.
cd /dev/shm/riir/tree/internal/app || exit 1
mkdir -p /dev/shm/riir/tmp
export TMPDIR=/dev/shm/riir/tmp
FORWARD_RUN_TC_RULE_MUTATION_TEST=1 \
FORWARD_PERF_BINARY=/dev/shm/riir/veer \
RIIR_SPIKE_RUST_BINARY=/dev/shm/riir/veer-ebpf-spike \
RIIR_SPIKE_TC_OBJECT=/dev/shm/riir/obj/forward-tc-bpf.o \
	./veer.test -test.run '^TestRIIRBidirectionalHotRestart$' -test.v -test.count=1 -test.timeout 10m
echo "BIDI_TEST_RC $?"
rm -rf /dev/shm/riir/tmp
