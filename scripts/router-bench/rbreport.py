#!/usr/bin/env python3
"""Summarises rb-run.sh results: medians over rounds per (wan, dut, test).

usage: rbreport.py <results.jsonl>... [--json out.json] [--md out.md]

Every number is the median of the rounds that produced it, with the lowest
and highest round next to it (min..max) in the Markdown tables. Rounds that
logged an error for a test are counted in "errors" and left out of the
median. The JSON keeps, per wan/dut/test/metric, {"med", "min", "max", "n"}.
"""
import json
import statistics
import sys
from collections import defaultdict

DUT_ORDER = ["plain", "ipt", "iptnft", "nft", "nftft", "owrt", "owrtft", "veer", "veerk"]
WAN_ORDER = ["ipoe", "pppoe"]
TESTS = {
    "setup": ["setup_seconds"],
    "idle": ["dut_cpu_pct", "dut_wakeups_per_s", "dut_pss_mb", "dut_rss_mb", "dut_procs", "host_busy_pct"],
    "tcp1-up": ["gbps", "retransmits", "host_busy_cores", "host_softirq_cores"],
    "tcp1-down": ["gbps", "retransmits", "host_busy_cores", "host_softirq_cores"],
    "tcp8-up": ["gbps", "retransmits", "host_busy_cores", "host_softirq_cores"],
    "tcp8-down": ["gbps", "retransmits", "host_busy_cores", "host_softirq_cores"],
    "udp64": ["rx_pps", "loss_pct", "jitter_ms", "host_ns_per_pkt", "softirq_ns_per_pkt"],
    "udp64x2": ["rx_pps", "loss_pct", "jitter_ms", "host_ns_per_pkt", "softirq_ns_per_pkt"],
    "udp1400": ["rx_pps", "rx_gbps", "loss_pct", "jitter_ms", "host_ns_per_pkt", "softirq_ns_per_pkt"],
    "udpfix": ["rx_pps", "loss_pct", "jitter_ms", "host_ns_per_pkt", "softirq_ns_per_pkt"],
    "rr": ["lat_p50_us", "lat_p90_us", "lat_p99_us", "lat_mean_us", "lat_stddev_us", "lat_max_us", "trans_per_s"],
    "rr-load": ["lat_p50_us", "lat_p90_us", "lat_p99_us", "lat_mean_us", "lat_stddev_us", "lat_max_us", "trans_per_s", "load_gbps"],
    "conns": ["conns_per_s", "conntrack_after", "host_busy_cores"],
    "uconns": ["conns_per_s", "conntrack_after", "host_busy_cores"],
    "uconns4": ["conns_per_s", "conntrack_after", "host_busy_cores"],
}


def load(paths):
    rows = []
    for p in paths:
        with open(p) as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    return rows


def summarise(rows):
    vals = defaultdict(lambda: defaultdict(list))
    errors = defaultdict(list)
    rounds = defaultdict(set)
    for r in rows:
        key = (r["wan"], r["dut"], r["test"])
        rounds[(r["wan"], r["dut"])].add(r["round"])
        if "error" in r:
            errors[key].append(f"r{r['round']}: {r['error'][:200]}")
            continue
        for m in TESTS.get(r["test"], []):
            v = r.get(m)
            if isinstance(v, (int, float)):
                vals[key][m].append(v)
    out = {}
    for (wan, dut, test), ms in vals.items():
        d = out.setdefault(wan, {}).setdefault(dut, {}).setdefault(test, {})
        for m, xs in ms.items():
            d[m] = {"med": round(statistics.median(xs), 4), "min": min(xs), "max": max(xs), "n": len(xs)}
    errs = {f"{w}/{d}/{t}": e for (w, d, t), e in errors.items()}
    rnd = {f"{w}/{d}": sorted(s) for (w, d), s in rounds.items()}
    return out, errs, rnd


def fmt(c, digits):
    if c is None:
        return "-"
    med = c["med"]
    if c["n"] > 1 and c["min"] != c["max"]:
        return f"{med:.{digits}f} ({c['min']:.{digits}f}..{c['max']:.{digits}f})"
    return f"{med:.{digits}f}"


def md(out, errs):
    lines = []
    cols = [
        ("setup", "setup_seconds", "setup s", 1),
        ("idle", "dut_cpu_pct", "idle CPU %", 2),
        ("idle", "dut_wakeups_per_s", "wakeups/s", 1),
        ("idle", "dut_pss_mb", "PSS MB", 1),
        ("tcp1-up", "gbps", "TCP1 up", 2),
        ("tcp1-down", "gbps", "TCP1 down", 2),
        ("tcp8-up", "gbps", "TCP8 up", 2),
        ("tcp8-down", "gbps", "TCP8 down", 2),
        ("udp64", "rx_pps", "UDP64 pps", 0),
        ("udp64x2", "rx_pps", "UDP64x2 pps", 0),
        ("udp1400", "rx_gbps", "UDP1400 Gb/s", 2),
        ("udpfix", "softirq_ns_per_pkt", "100k pps softirq ns/pkt", 0),
        ("udpfix", "host_ns_per_pkt", "100k pps host ns/pkt", 0),
        ("rr", "lat_p50_us", "RR p50 us", 0),
        ("rr", "lat_p99_us", "RR p99 us", 0),
        ("rr-load", "lat_p50_us", "loaded p50 us", 0),
        ("rr-load", "lat_p99_us", "loaded p99 us", 0),
        ("conns", "conns_per_s", "TCP conn/s", 0),
        ("uconns", "conns_per_s", "UDP flow/s", 0),
    ]
    for wan in WAN_ORDER:
        if wan not in out:
            continue
        duts = [d for d in DUT_ORDER if d in out[wan]] + sorted(d for d in out[wan] if d not in DUT_ORDER)
        lines.append(f"## {wan}\n")
        lines.append("| metric | " + " | ".join(duts) + " |")
        lines.append("|---|" + "---|" * len(duts))
        for test, m, label, digits in cols:
            cells = [fmt(out[wan][d].get(test, {}).get(m), digits) for d in duts]
            lines.append(f"| {label} | " + " | ".join(cells) + " |")
        lines.append("")
    if errs:
        lines.append("## errors\n")
        for k, e in sorted(errs.items()):
            lines.append(f"- {k}: " + " | ".join(e))
    return "\n".join(lines) + "\n"


def main(argv):
    paths, js, mdp = [], None, None
    it = iter(argv)
    for a in it:
        if a == "--json":
            js = next(it)
        elif a == "--md":
            mdp = next(it)
        else:
            paths.append(a)
    out, errs, rnd = summarise(load(paths))
    text = md(out, errs)
    if mdp:
        with open(mdp, "w", newline="\n") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    if js:
        with open(js, "w", newline="\n") as f:
            json.dump({"results": out, "errors": errs, "rounds": rnd}, f, indent=1, sort_keys=True)


if __name__ == "__main__":
    main(sys.argv[1:])
