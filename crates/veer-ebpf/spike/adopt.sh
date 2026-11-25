#!/bin/sh
# adopt.sh: runs TestRIIRSpikeAdoptionFromGo (zz_riir_spike_linux_test.go.txt
# copied into a scratch tree's internal/app as a _test.go file) from a minimal
# tree: go.mod plus internal/app/ebpf (.c, include/, .o newer than the
# sources), with the Go test binary in internal/app. The real daemon
# (FORWARD_PERF_BINARY, cross-built from riir-go-baseline) forwards a full-NAT
# TC rule, a TCP client keeps running, the daemon stops with the hot restart
# marker and pins its maps, and the Rust loader adopts them.
cd /dev/shm/riir/tree/internal/app || exit 1
export TMPDIR=/dev/shm/riir/tmp
FORWARD_RUN_TC_RULE_MUTATION_TEST=1 \
FORWARD_PERF_BINARY=/dev/shm/riir/veer \
RIIR_SPIKE_RUST_BINARY=/dev/shm/riir/veer-ebpf-spike \
RIIR_SPIKE_TC_OBJECT=/dev/shm/riir/obj/forward-tc-bpf.o \
	./veer.test -test.run '^TestRIIRSpikeAdoptionFromGo$' -test.v -test.count=1 -test.timeout 10m
echo "ADOPT_TEST_RC $?"
