#!/usr/bin/env python3
"""Scratch copy of scripts/verify-kernel-load-matrix.py for the RIIR eBPF
loader spike (docs/riir/spike-ebpf.md).

Same QEMU flow (busybox initramfs, -m 512 on the test box, one boot per
kernel), with three changes: kernels come from vmlinuz files already on the
machine (--vmlinuz name=path) instead of pinned packages; the guest runs the
scratch Go test TestRIIRSpikeLoadStats (the smoke test's loads, with the
verifier's stats log) and, next to it, the Rust loader
`veer-ebpf-spike load` on the same objects; the guest also tries the kfunc
probe objects with the Rust loader (informational).
"""

import argparse
import gzip
import os
from pathlib import Path
import re
import stat
import subprocess
import time

TESTS = ("TestRIIRSpikeLoadStats",)
TEST_PATTERN = "^(" + "|".join(TESTS) + ")$"
OBJECTS = (
    "forward-tc-bpf.o",
    "forward-xdp-bpf.o",
    "plugin-xdp-dispatcher-bpf.o",
    "drop-watch-bpf.o",
    "veer-kfuncs-probe-bpf.o",
    "veer-kfuncs-wan-probe-bpf.o",
    "veer-kfuncs-ingress-probe-bpf.o",
)
INIT = f"""#!/bin/sh
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
mount -t tmpfs tmp /tmp
echo "GUEST_KERNEL $(uname -r)"
cd /repo/internal/app
RIIR_SPIKE=1 RIIR_SPIKE_OBJ_DIR=/repo/internal/app/ebpf ./veer.test -test.run '{TEST_PATTERN}' -test.count=1 -test.v > /tmp/out.txt 2>&1
echo "GUEST_RC $?"
cat /tmp/out.txt
rm -f ./veer.test
/repo/veer-ebpf-spike load --tc ebpf/forward-tc-bpf.o --xdp ebpf/forward-xdp-bpf.o --dispatcher ebpf/plugin-xdp-dispatcher-bpf.o --drop-watch ebpf/drop-watch-bpf.o --stats both --profile smoke > /tmp/rust.txt 2>/tmp/rust.err
echo "GUEST_RUST_RC $?"
cat /tmp/rust.txt /tmp/rust.err
/repo/veer-ebpf-spike load --probe ebpf/veer-kfuncs-probe-bpf.o --probe ebpf/veer-kfuncs-wan-probe-bpf.o --probe ebpf/veer-kfuncs-ingress-probe-bpf.o 2>/dev/null
echo "GUEST_PROBE_RC $?"
echo "GUEST_END"
poweroff -f
"""
APPLETS = ("sh", "mount", "poweroff", "cat", "echo", "uname", "rm")


class NewcArchive:
    """Writes the initramfs as a newc cpio archive, keeping modification times."""

    def __init__(self, stream):
        self.stream = stream
        self.inode = 1

    def _entry(self, name, mode, data=b"", mtime=0):
        name_bytes = name.encode() + b"\0"
        header = "070701" + "".join(f"{value:08x}" for value in (
            self.inode, mode, 0, 0, 1, int(mtime), len(data), 0, 0, 0, 0, len(name_bytes), 0))
        self.inode += 1
        self.stream.write(header.encode() + name_bytes)
        self.stream.write(b"\0" * (-(110 + len(name_bytes)) % 4))
        self.stream.write(data)
        self.stream.write(b"\0" * (-len(data) % 4))

    def directory(self, name):
        self._entry(name, stat.S_IFDIR | 0o755)

    def file(self, name, source, mode=None):
        info = source.stat()
        self._entry(name, stat.S_IFREG | (mode if mode is not None else stat.S_IMODE(info.st_mode)),
                    source.read_bytes(), info.st_mtime)

    def text(self, name, text, mode):
        self._entry(name, stat.S_IFREG | mode, text.encode(), time.time())

    def symlink(self, name, target):
        self._entry(name, stat.S_IFLNK | 0o777, target.encode())

    def close(self):
        self._entry("TRAILER!!!", 0)


def busybox_libraries(busybox):
    result = subprocess.run(["ldd", str(busybox)], capture_output=True, text=True, check=False)
    libraries = []
    for line in result.stdout.splitlines():
        match = re.search(r"(/\S+)\s+\(0x", line)
        if match:
            libraries.append(Path(match.group(1)))
    return libraries


def build_initramfs(path, busybox, test_binary, rust_binary, objects):
    with gzip.open(path, "wb", compresslevel=1) as compressed:
        archive = NewcArchive(compressed)
        for directory in ("bin", "proc", "sys", "dev", "tmp", "repo", "repo/internal", "repo/internal/app",
                          "repo/internal/app/ebpf"):
            archive.directory(directory)
        archive.file("bin/busybox", busybox, 0o755)
        for applet in APPLETS:
            archive.symlink(f"bin/{applet}", "busybox")
        made = set()
        for library in busybox_libraries(busybox):
            parts = library.parent.parts[1:]
            for depth in range(1, len(parts) + 1):
                directory = "/".join(parts[:depth])
                if directory not in made:
                    archive.directory(directory)
                    made.add(directory)
            archive.file(str(library)[1:], library.resolve(), 0o755)
        archive.text("init", INIT, 0o755)
        for name in OBJECTS:
            archive.file("repo/internal/app/ebpf/" + name, objects / name)
        archive.file("repo/internal/app/veer.test", test_binary, 0o755)
        archive.file("repo/veer-ebpf-spike", rust_binary, 0o755)
        archive.close()


def boot(name, kernel, initramfs, memory, output):
    accelerator = "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg"
    console = output / f"{name}-console.log"
    print(f"boot {name}: accelerator={accelerator}, memory={memory} MiB", flush=True)
    started = time.monotonic()
    try:
        result = subprocess.run(
            ["qemu-system-x86_64", "-accel", accelerator, "-m", str(memory), "-smp", "2",
             "-cpu", "host" if accelerator == "kvm" else "max",
             "-display", "none", "-monitor", "none", "-serial", f"file:{console}",
             "-no-reboot", "-nic", "none", "-kernel", str(kernel), "-initrd", str(initramfs),
             "-append", "console=ttyS0 rdinit=/init panic=-1 quiet"],
            timeout=1800 if accelerator == "kvm" else 3600, check=False)
        if result.returncode != 0:
            print(f"{name}: QEMU exited with {result.returncode}", flush=True)
    except subprocess.TimeoutExpired:
        print(f"{name}: guest timed out", flush=True)
    text = console.read_text(encoding="utf-8", errors="replace").replace("\r", "") if console.exists() else ""
    start, end = text.find("GUEST_KERNEL"), text.find("GUEST_END")
    report = text[start:end + len("GUEST_END")] if start >= 0 and end > start else text[-6000:]
    (output / f"{name}-report.txt").write_text(report, encoding="utf-8")
    passed = ("GUEST_RC 0\n" in report and all(f"--- PASS: {test} " in report for test in TESTS)
              and "GUEST_RUST_RC 0\n" in report and "--- FAIL" not in report)
    lines = [line for line in report.splitlines()
             if line.startswith(("GUEST_", "--- ", "GOCASE", "CASE", "FEATURES", "GOFEATURES", "ERROR"))]
    print("\n".join(line[:300] for line in lines), flush=True)
    print(f"{name}: {'passed' if passed else 'FAILED'} in {time.monotonic() - started:.0f}s", flush=True)
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--test-binary", required=True, type=Path)
    parser.add_argument("--rust-binary", required=True, type=Path)
    parser.add_argument("--objects", required=True, type=Path)
    parser.add_argument("--vmlinuz", action="append", required=True, help="name=path")
    parser.add_argument("--memory", type=int, default=512)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--busybox", type=Path, default=Path("/usr/bin/busybox"))
    parser.add_argument("--delete-test-binary", action="store_true",
                        help="delete the test binary once it is in the initramfs (it is RAM in /dev/shm)")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    initramfs = args.output / "initramfs.gz"
    build_initramfs(initramfs, args.busybox.resolve(), args.test_binary.resolve(), args.rust_binary.resolve(),
                    args.objects.resolve())
    if args.delete_test_binary:
        args.test_binary.unlink()
    failed = []
    for item in args.vmlinuz:
        name, path = item.split("=", 1)
        if not boot(name, Path(path), initramfs, args.memory, args.output.resolve()):
            failed.append(name)
    initramfs.unlink()
    if failed:
        raise SystemExit(f"failed on: {', '.join(failed)}")
    print("all kernels passed", flush=True)


if __name__ == "__main__":
    main()
