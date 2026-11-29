#!/usr/bin/env python3
"""Compares two blackbox_run.sh output directories (the Go baseline daemon's
and the Rust daemon's): every test's result and duration (subtests too),
and the timings and counters the tests print, side by side as Markdown.

usage: blackbox_compare.py <go out dir> <rust out dir> [<label a> <label b>]

Exit status 1 when a test passes in the first directory but not in the
second (a regression), 0 otherwise. A test run several times
(BLACKBOX_COUNT) shows each result, e.g. "PASS 7.1s, FAIL 7.0s".
"""
import os
import re
import sys

RESULT = re.compile(r"^(\s*)--- (PASS|FAIL|SKIP): (\S+) \(([0-9.]+)s\)")

# Lines the tests and scripts print with a number worth comparing:
# (name, regexp with one or more groups, unit).
METRICS = [
    ("hot restart shutdown", re.compile(r"daemon shut down for a hot restart in (\S+)"), ""),
    ("poller", re.compile(r"poller: (\d+) requests, (\d+) failed"), "requests, failed"),
    ("slowest", re.compile(r"slowest (\S+): (\S+)"), ""),
    ("baseline", re.compile(r"baseline: (.*)"), ""),
    ("after cycles", re.compile(r"after \d+ cycles: (.*)"), ""),
    ("tc payload", re.compile(r"tc payload=([0-9.]+) MiB/s"), "MiB/s"),
    ("stability", re.compile(r"plugin stability passed: (.*)"), ""),
    ("fast path", re.compile(r"(\S+ forward): (\d+) of (\d+) packets left from fast-path records"), "packets of"),
    ("LAN over PPPoE", re.compile(r"(LAN TCP [^:]*): (.*)"), ""),
    ("session up", re.compile(r"(\S+): session up after (\d+) probe"), "probes"),
    ("iperf3", re.compile(r"^\[(?:SUM| *\d+)\]\s+\S+\s+sec\s+(\S+ \S+)\s+(\S+ \S+/sec)(?:\s+\d+)?\s+(sender|receiver)"), ""),
    ("redial", re.compile(r"redial (\S+): trigger (\S+), new session (\d+) ms"), "ms"),
    ("flow cache", re.compile(r"flow cache during the LAN download: (\d+) packets"), "packets"),
]


def parse_go_log(path):
    results = {}
    metrics = []
    stack = []
    with open(path, errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = RESULT.match(line)
            if m:
                depth = len(m.group(1)) // 4
                # A subtest's name has its parent's; an indented top-level
                # name is a child process's output quoted in a log line.
                if (depth == 0) == ("/" not in m.group(3)):
                    results.setdefault(m.group(3), []).append((m.group(2), float(m.group(4))))
                continue
            if line.startswith("=== RUN"):
                stack = [line.split()[-1]]
            for name, rx, unit in METRICS:
                mm = rx.search(line)
                if mm:
                    test = stack[0].split("/")[0] if stack else os.path.basename(path)
                    metrics.append((test, name, " ".join(mm.groups()), unit))
    return results, metrics


def median(values):
    values = sorted(values)
    if not values:
        return None
    mid = len(values) // 2
    return values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2


def parse_perf_tc(path):
    # "tc <profile> <baseline|profile> <round> <MiB/s>" per sample, as the
    # release gate's run_tc_performance pairs them.
    samples = {}
    for line in open(path):
        parts = line.split()
        if len(parts) == 5 and parts[0] == "tc" and parts[4] != "none":
            samples.setdefault(parts[1], {}).setdefault(parts[3], {})[parts[2]] = float(parts[4])
    out = []
    for profile, rounds in samples.items():
        base = [r["baseline"] for r in rounds.values() if "baseline" in r]
        prof = [r["profile"] for r in rounds.values() if "profile" in r]
        ratios = [r["profile"] / r["baseline"] for r in rounds.values() if "baseline" in r and "profile" in r and r["baseline"] > 0]
        out.append(("TestDataplanePerfMatrix", f"tc {profile}", f"baseline {median(base):.1f} profile {median(prof):.1f} MiB/s ratio {median(ratios):.3f}", "median"))
    return out


def parse_dir(path):
    results, metrics = {}, []
    if not os.path.isdir(path):
        return results, metrics
    for name in sorted(os.listdir(path)):
        full = os.path.join(path, name)
        if name.endswith(".log") and not name.startswith("pppoe-"):
            r, m = parse_go_log(full)
            results.update(r)
            metrics += m
        elif name == "pppoe.status":
            for line in open(full):
                parts = line.split()
                if len(parts) >= 3:
                    results[parts[0]] = [("PASS" if parts[1] == "0" else f"FAIL(exit {parts[1]})", int(parts[2]) / 1000)]
        elif name == "perf-tc.status":
            metrics += parse_perf_tc(full)
        elif name.startswith("pppoe-") and name.endswith(".log"):
            variant = name[: -len(".log")]
            for line in open(full, errors="replace"):
                for mname, rx, unit in METRICS:
                    mm = rx.search(line)
                    if mm:
                        metrics.append((variant, mname, " ".join(mm.groups()), unit))
    return results, metrics


def fmt(entries):
    if not entries:
        return "-"
    return ", ".join(f"{status} {secs:.1f}s" for status, secs in entries)


def main():
    a, b = sys.argv[1], sys.argv[2]
    la, lb = (sys.argv[3], sys.argv[4]) if len(sys.argv) > 4 else ("go", "rust")
    ra, ma = parse_dir(a)
    rb, mb = parse_dir(b)
    regressions = []
    print(f"| test | {la} | {lb} |")
    print("|---|---|---|")
    for name in sorted(set(ra) | set(rb)):
        ea, eb = ra.get(name, []), rb.get(name, [])
        mark = ""
        if ea and all(s == "PASS" for s, _ in ea) and not (eb and all(s == "PASS" for s, _ in eb)):
            regressions.append(name)
            mark = " **regression**"
        print(f"| {name} | {fmt(ea)} | {fmt(eb)}{mark} |")
    print()
    print(f"| test | metric | {la} | {lb} |")
    print("|---|---|---|---|")
    keys = []
    for test, name, _, _ in ma + mb:
        if (test, name) not in keys:
            keys.append((test, name))
    for test, name in keys:
        va = "; ".join(v for t, n, v, _ in ma if (t, n) == (test, name)) or "-"
        vb = "; ".join(v for t, n, v, _ in mb if (t, n) == (test, name)) or "-"
        print(f"| {test} | {name} | {va} | {vb} |")
    if regressions:
        print(f"\n{len(regressions)} regression(s): {' '.join(regressions)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
