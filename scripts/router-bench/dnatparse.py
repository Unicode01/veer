#!/usr/bin/env python3
"""dnat.sh logs (<scenario>-r<round>.log) -> {scenario: {mode: {metric: median}}, "_rounds": n}"""
import json
import os
import re
import statistics
import sys
from collections import defaultdict

LINE = re.compile(r"\s(\S+) payload=([\d.]+) MiB/s wire=([\d.]+) MiB/s payload_pps=(\d+) wire_pps=(\d+) conn=([\d.]+)/s cpu=([\d.]+)s payload/cpu=\S+ MiB/s host=([\d.]+) cores")
vals = defaultdict(lambda: defaultdict(lambda: defaultdict(list)))
rounds = set()
for path in sys.argv[1:]:
    m = re.match(r"(.+)-r(\d+)\.log$", os.path.basename(path))
    if not m:
        continue
    sc, r = m.group(1), int(m.group(2))
    rounds.add(r)
    for line in open(path, encoding="utf-8", errors="replace"):
        x = LINE.search(line)
        if not x:
            continue
        mode = x.group(1)
        for k, i in (("payload_mibs", 2), ("wire_mibs", 3), ("payload_pps", 4), ("wire_pps", 5), ("conn_per_s", 6), ("host_cores", 8)):
            vals[sc][mode][k].append(float(x.group(i)))
out = {sc: {mode: {k: round(statistics.median(v), 2) for k, v in ks.items()} | {"n": len(ks["payload_mibs"])} for mode, ks in modes.items()}
       for sc, modes in vals.items()}
out["_rounds"] = len(rounds)
json.dump(out, sys.stdout, indent=1, sort_keys=True)
