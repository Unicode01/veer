#!/usr/bin/env python3
"""Phase 5d summary (docs/riir/phase5.md): the forward group's rounds of
two daemons, judged as section 3 does.

usage: ab_forward.py <go out dir> <rust out dir> [labels]

Each out dir is a blackbox_run.sh output directory that ran the forward
group one or more times (blackbox_box.sh: <work>/results/<label>). A pass
of the group is one round; a scenario's log is forward-<pass>-<scenario>.log
and its BPF samples forward-<pass>-<scenario>-bpf.txt.

Per scenario and mode: the payload rate (MiB/s for bulk, connections/s for
the connection scenarios, payload packets/s for UDP), and in userspace
mode the payload per second of the daemon's CPU (MiB per CPU second; the
test's "payload/cpu"), both higher is better. Per scenario and BPF program name (sched_cls and
xdp): the run time per run in ns, lower is better, over the middle 60 % of
each program's active samples (the samples in which its run_cnt grew), all
instances of a name pooled by their runs.

Judgement: Rust passes when its median is no worse than Go's by more than
the larger of 5 % and Go's spread (max - min). Prints a markdown table.
"""
import os
import re
import statistics
import sys

RESULT = re.compile(
    r"^\s*\S+\.go:\d+: (\S+) payload=([\d.]+) MiB/s wire=[\d.]+ MiB/s payload_pps=(\d+) wire_pps=\d+ "
    r"conn=([\d.]+)/s cpu=([\d.]+)s payload/cpu=([\d.]+) MiB/s host=([\d.]+) cores")
PROG = re.compile(r"^(\d+): (sched_cls|xdp)\s+(?:name (\S+))?.*?run_time_ns (\d+) run_cnt (\d+)")
LOG = re.compile(r"^forward-(\d{8}-\d{6})-([a-z-]+)\.log$")


def rate_of(scenario, payload, pps, conn):
    if scenario.endswith("bulk"):
        return payload, "MiB/s"
    if scenario.endswith("udp"):
        return pps, "pps"
    return conn, "conn/s"


def bpf_times(path):
    """{name: ns per run} over the middle 60 % of each program's activity."""
    series = {}
    t = None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("t "):
                    t = float(line.split()[1])
                    continue
                m = PROG.match(line)
                if m and t is not None:
                    pid, _, name, ns, cnt = m.groups()
                    series.setdefault((pid, name or "?"), []).append((t, int(ns), int(cnt)))
    except FileNotFoundError:
        return {}
    pooled = {}
    for (pid, name), rows in series.items():
        active = [rows[i] for i in range(1, len(rows)) if rows[i][2] > rows[i - 1][2]]
        if len(active) < 5:
            continue
        a, b = active[0][0], active[-1][0]
        window = [r for r in rows if a + 0.2 * (b - a) <= r[0] <= a + 0.8 * (b - a)]
        if len(window) < 2 or window[-1][2] <= window[0][2]:
            continue
        ns, cnt = pooled.get(name, (0, 0))
        pooled[name] = (ns + window[-1][1] - window[0][1], cnt + window[-1][2] - window[0][2])
    return {name: ns / cnt for name, (ns, cnt) in pooled.items() if cnt}


def collect(out_dir):
    """{measure: [value per round]} and the measures' units / directions."""
    values = {}
    meta = {}
    for fn in sorted(os.listdir(out_dir)):
        m = LOG.match(fn)
        if not m:
            continue
        _, scenario = m.groups()
        with open(os.path.join(out_dir, fn), encoding="utf-8", errors="replace") as f:
            for line in f:
                r = RESULT.match(line)
                if not r:
                    continue
                mode = r.group(1)
                payload, pps, conn, cpu, per_cpu = (float(r.group(i)) for i in (2, 3, 4, 5, 6))
                rate, unit = rate_of(scenario, payload, pps, conn)
                key = "%s %s rate (%s)" % (scenario, mode, unit)
                values.setdefault(key, []).append(rate)
                meta[key] = "higher"
                if mode == "userspace":  # in tc and xdp the daemon is not on the path
                    key = "%s %s payload per daemon CPU s (MiB)" % (scenario, mode)
                    values.setdefault(key, []).append(per_cpu)
                    meta[key] = "higher"
        for name, ns in sorted(bpf_times(os.path.join(out_dir, fn[:-4] + "-bpf.txt")).items()):
            key = "%s BPF %s (ns per run)" % (scenario, name)
            values.setdefault(key, []).append(ns)
            meta[key] = "lower"
    return values, meta


def judge(go, rust, better):
    gm, rm = statistics.median(go), statistics.median(rust)
    spread = max(go) - min(go)
    allowed = max(0.05 * gm, spread)
    worse = (gm - rm) if better == "higher" else (rm - gm)
    verdict = "pass" if worse <= allowed else "FAIL"
    if len(go) < 3 or len(rust) < 3:
        verdict += " (n<3)"
    return gm, rm, spread, allowed, verdict


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    labels = (sys.argv[3] if len(sys.argv) > 3 else "go rust").split()
    go, meta = collect(sys.argv[1])
    rust, meta_r = collect(sys.argv[2])
    meta.update(meta_r)
    print("| measure | %s median (n) | %s median (n) | %s spread | allowed | verdict |" % (labels[0], labels[1], labels[0]))
    print("|---|---|---|---|---|---|")
    failed = 0
    for key in sorted(set(go) | set(rust)):
        g, r = go.get(key, []), rust.get(key, [])
        if not g or not r:
            print("| %s | %s | %s | | | missing |" % (key, len(g), len(r)))
            continue
        gm, rm, spread, allowed, verdict = judge(g, r, meta[key])
        failed += verdict.startswith("FAIL")
        print("| %s | %.4g (%d) | %.4g (%d) | %.3g | %.3g | %s |" % (key, gm, len(g), rm, len(r), spread, allowed, verdict))
    print("\n%d measures failed" % failed)


if __name__ == "__main__":
    main()
