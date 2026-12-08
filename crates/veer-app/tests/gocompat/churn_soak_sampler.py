#!/usr/bin/env python3
"""Phase 5e part 2 (docs/riir/phase5.md §10): a resource sampler for
TestDaemonChurnSoak, which checks the daemon's descriptors itself, logs its
threads and does not look at memory.

  churn_soak_sampler.py <out prefix> <stop file>
      blackbox_run.sh's observer (BLACKBOX_OBSERVER="python3 -I
      churn_soak_sampler.py"), started inside the churn group's namespace
      next to the test. Every second, for each daemon the test runs (its
      copy of FORWARD_PERF_BINARY, `.../forward --config ...`): PID, VmRSS,
      RssAnon, RssFile, VmHWM (status), Pss, Pss_Anon, LazyFree (smaps_rollup), the
      descriptor and thread counts and the CPU ticks. Every 0.25 s the new
      lines of the test's -test.v log ($CHURN_SAMPLER_TEST_LOG, default
      <dir of out prefix>/churn.log), timed as they appear: the test's
      phase boundaries (hot restart shutdowns, the leak phase's baseline
      and "after N cycles" samples, the poller's results, the verdict).
      Ends when the stop file exists or after $CHURN_SAMPLER_MAX_S
      (default 3600) s. Writes <out prefix>.jsonl (samples and events) and
      <out prefix>-summary.json (see summarize).
  churn_soak_sampler.py summary RESULTS_DIR
      the table of every <RESULTS_DIR>/churn-<version>-<n>/ run (markdown
      on stdout, churn-summary.md and .json in RESULTS_DIR).
"""
import json
import os
import re
import sys
import time

CLK = os.sysconf("SC_CLK_TCK")
EVENTS = (
    ("run", re.compile(r"^=== RUN\s+(\S+)")),
    ("shutdown", re.compile(r"daemon shut down for a hot restart in (\S+)")),
    ("baseline", re.compile(r"baseline: (\d+) fds, (-?\d+) goroutines, (\d+) threads")),
    ("after", re.compile(r"after (\d+) cycles: (\d+) fds, (-?\d+) goroutines, (\d+) threads")),
    ("poller", re.compile(r"poller: (\d+) requests, (\d+) failed outside hot restarts")),
    ("slowest", re.compile(r"slowest (\S+): (\S+)")),
    ("slow", re.compile(r"slow request: (.*)")),
    ("failure", re.compile(r"poll failure: (.*)")),
    ("result", re.compile(r"^--- (PASS|FAIL|SKIP): (\S+) \(([\d.]+)s\)")),
)


def daemons():
    """PIDs of the test's daemons: argv[0] .../forward with --config."""
    out = []
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open("/proc/%s/cmdline" % entry, "rb") as f:
                argv = [a.decode(errors="replace") for a in f.read().split(b"\0") if a]
        except OSError:
            continue
        if argv and os.path.basename(argv[0]) == "forward" and "--config" in argv:
            out.append(int(entry))
    return sorted(out)


TIDS_SEEN = {}


def sample(pid):
    row = {"pid": pid}
    with open("/proc/%d/status" % pid) as f:
        for line in f:
            key = line.split(":")[0]
            if key in ("VmRSS", "RssAnon", "RssFile", "RssShmem", "VmHWM"):
                row[key] = int(line.split()[1])
            elif key == "Threads":
                row["threads"] = int(line.split()[1])
            elif key == "THP_enabled":
                row["THP_enabled"] = int(line.split()[1])
    with open("/proc/%d/smaps_rollup" % pid) as f:
        for line in f:
            key = line.split(":")[0]
            if key in ("Pss", "Pss_Anon", "Anonymous", "LazyFree"):
                row[key] = int(line.split()[1])
    row["fds"] = len(os.listdir("/proc/%d/fd" % pid))
    # Thread turnover: every thread ID seen so far (a thread that lives
    # less than a sampling interval is missed), against the count alive.
    # New threads by name (comm), to tell where the turnover comes from.
    seen = TIDS_SEEN.setdefault(pid, set())
    new = {}
    for tid in os.listdir("/proc/%d/task" % pid):
        if int(tid) in seen:
            continue
        seen.add(int(tid))
        try:
            with open("/proc/%d/task/%s/comm" % (pid, tid)) as f:
                name = f.read().strip()
        except OSError:
            name = "?"
        new[name] = new.get(name, 0) + 1
    row["tids_seen"] = len(seen)
    if new:
        row["new_threads"] = new
    with open("/proc/%d/stat" % pid) as f:
        stat = f.read()
    fields = stat[stat.rindex(")") + 2:].split()
    row["ticks"] = int(fields[11]) + int(fields[12])
    row["start"] = int(fields[19])
    return row


def fd_kind(target):
    """A descriptor's kind: socket, pipe, anon_inode:[eventfd], /dev/..., a
    path with its numbers masked."""
    if target.startswith(("socket:", "pipe:")):
        return target.split(":")[0]
    if target.startswith("anon_inode:"):
        return target
    return re.sub(r"\d+", "N", target)


def mapping_kind(name):
    if not name:
        return "anonymous"
    if name.startswith("["):
        return re.sub(r"\d+", "N", name)
    return "file"


def snapshot(pid):
    """The daemon's descriptors by kind and its mappings by kind (count,
    Rss, Anonymous, Pss, LazyFree in kB), with the raw listings."""
    out = {"pid": pid, "t": round(time.time(), 3), "fds": {}, "maps": {}}
    lines = []
    fd_dir = "/proc/%d/fd" % pid
    for fd in sorted(os.listdir(fd_dir), key=int):
        try:
            target = os.readlink(os.path.join(fd_dir, fd))
        except OSError:
            continue
        lines.append("%s %s" % (fd, target))
        kind = fd_kind(target)
        out["fds"][kind] = out["fds"].get(kind, 0) + 1
    current = None
    with open("/proc/%d/smaps" % pid) as f:
        smaps = f.read()
    for line in smaps.splitlines():
        head = re.match(r"^[0-9a-f]+-[0-9a-f]+ \S+ \S+ \S+ \S+\s*(.*)$", line)
        if head:
            current = out["maps"].setdefault(mapping_kind(head.group(1).strip()),
                                             {"count": 0, "Rss": 0, "Anonymous": 0, "Pss": 0, "LazyFree": 0})
            current["count"] += 1
            continue
        key = line.split(":")[0]
        if current is not None and key in ("Rss", "Anonymous", "Pss", "LazyFree"):
            current[key] += int(line.split()[1])
    return out, lines, smaps


def keep_snapshot(snap, path, now):
    """Writes a snapshot's raw listings next to the results; returns its
    summary with its age at the event."""
    out, lines, smaps = snap
    with open(path + ".txt", "w") as f:
        f.write("\n".join(lines) + "\n")
    with open(path + "-smaps.txt", "w") as f:
        f.write(smaps)
    return dict(out, age_s=round(now - out["t"], 2))


def observe(prefix, stop):
    limit = float(os.environ.get("CHURN_SAMPLER_MAX_S", "3600"))
    test_log = os.environ.get("CHURN_SAMPLER_TEST_LOG") or os.path.join(os.path.dirname(prefix), "churn.log")
    t0 = time.time()
    out = open(prefix + ".jsonl", "w")
    samples, events = [], []
    state = {"offset": 0, "pending": b""}
    # The latest snapshot of each daemon, taken every SNAP_S s: the test
    # stops its daemon within a fraction of a second of logging its "after"
    # sample, often before that line is read here, and the daemon is
    # settled (no churn) for several seconds before either sample.
    snap_every = float(os.environ.get("CHURN_SAMPLER_SNAP_S", "2"))
    latest = {}

    def read_log(now):
        """The test log: complete new lines, timed as they appear."""
        try:
            with open(test_log, "rb") as f:
                f.seek(state["offset"])
                data = f.read()
            state["offset"] += len(data)
            state["pending"] += data
        except OSError:
            pass
        while b"\n" in state["pending"]:
            raw, state["pending"] = state["pending"].split(b"\n", 1)
            line = raw.decode(errors="replace").rstrip()
            text = line.strip()
            for kind, pattern in EVENTS:
                m = pattern.search(text) if kind != "result" and kind != "run" else pattern.search(line)
                if m:
                    event = {"t": round(now, 3), "event": kind, "groups": list(m.groups()), "line": text[:300]}
                    if kind in ("baseline", "after"):
                        # The daemon is settled now: its descriptors and
                        # mappings, live, else its latest snapshot.
                        live = set()
                        for pid in daemons():
                            try:
                                latest[pid] = snapshot(pid)
                                live.add(pid)
                            except (OSError, ValueError):
                                pass
                        for pid, snap in latest.items():
                            if pid in live or now - snap[0]["t"] <= 3 * snap_every:
                                event.setdefault("snapshots", []).append(
                                    keep_snapshot(snap, "%s-%s-%d" % (prefix, kind, pid), now))
                    events.append(event)
                    out.write(json.dumps(event) + "\n")
                    break
            else:
                # Other t.Log/t.Error lines of the test (file.go:N: ...).
                if re.match(r"^\s+\S+_test\.go:\d+: ", line) and len(events) < 2000:
                    event = {"t": round(now, 3), "event": "log", "line": text[:300]}
                    events.append(event)
                    out.write(json.dumps(event) + "\n")

    next_sample = next_snap = t0
    while not os.path.exists(stop) and time.time() - t0 < limit:
        now = time.time()
        read_log(now)
        if now >= next_snap:
            next_snap = now + snap_every
            pids = daemons()
            for pid in list(latest):
                if pid not in pids and now - latest[pid][0]["t"] > 10 * snap_every:
                    del latest[pid]
            for pid in pids:
                try:
                    latest[pid] = snapshot(pid)
                except (OSError, ValueError):
                    pass
        if now >= next_sample:
            next_sample += 1
            if next_sample < now:
                next_sample = now + 1
            rows = []
            for pid in daemons():
                try:
                    rows.append(sample(pid))
                except (OSError, ValueError, IndexError):
                    continue  # it went away
            item = {"t": round(now, 3), "rows": rows}
            samples.append(item)
            out.write(json.dumps(item) + "\n")
            out.flush()
        time.sleep(0.25)
    # The last lines (the verdict) can land just before the stop file.
    read_log(time.time())
    out.close()
    summary = summarize(samples, events, t0)
    summary["stopped_by"] = "stop file" if os.path.exists(stop) else "time limit"
    with open(prefix + "-summary.json", "w") as f:
        json.dump(summary, f, indent=1)


def nearest(samples, t, pid=None):
    best = None
    for s in samples:
        rows = [r for r in s["rows"] if pid is None or r["pid"] == pid]
        if len(rows) != 1:
            continue
        if best is None or abs(s["t"] - t) < abs(best[0] - t):
            best = (s["t"], rows[0])
    return best


def slope_per_min(points):
    """Least-squares slope of (t, value) points, per minute."""
    if len(points) < 3:
        return None
    n = len(points)
    mt = sum(p[0] for p in points) / n
    mv = sum(p[1] for p in points) / n
    den = sum((p[0] - mt) ** 2 for p in points)
    if den == 0:
        return None
    return sum((p[0] - mt) * (p[1] - mv) for p in points) / den * 60


def summarize(samples, events, t0):
    """Per run: the daemon PIDs and their time spans, the test's own
    samples (baseline, after) and the sampler's nearest to them, memory at
    the start and end of the leak phase and its slope over it, the
    shutdown times, the poller's results and the verdict."""
    out = {"t0": round(t0, 3), "samples": len(samples), "events": len(events)}
    spans = {}
    for s in samples:
        for r in s["rows"]:
            span = spans.setdefault(r["pid"], {"pid": r["pid"], "first": s["t"], "last": s["t"], "n": 0,
                                               "max_VmRSS_kb": 0, "max_threads": 0, "max_fds": 0})
            span["last"] = s["t"]
            span["n"] += 1
            span["max_VmRSS_kb"] = max(span["max_VmRSS_kb"], r.get("VmRSS", 0))
            span["max_threads"] = max(span["max_threads"], r.get("threads", 0))
            span["max_fds"] = max(span["max_fds"], r.get("fds", 0))
    out["daemons"] = [dict(v, first=round(v["first"] - t0, 1), last=round(v["last"] - t0, 1))
                      for v in sorted(spans.values(), key=lambda x: x["first"])]
    out["overlap_samples"] = sum(1 for s in samples if len(s["rows"]) > 1)
    out["thp_enabled"] = sorted({r["THP_enabled"] for s in samples for r in s["rows"] if "THP_enabled" in r})
    first = lambda kind: next((e for e in events if e["event"] == kind), None)  # noqa: E731
    out["shutdowns"] = [e["groups"][0] for e in events if e["event"] == "shutdown"]
    out["poller"] = None
    poller = first("poller")
    if poller:
        out["poller"] = {"requests": int(poller["groups"][0]), "failed": int(poller["groups"][1])}
    out["slowest"] = {e["groups"][0]: e["groups"][1] for e in events if e["event"] == "slowest"}
    out["slow_requests"] = [e["groups"][0] for e in events if e["event"] == "slow"]
    out["poll_failures"] = [e["groups"][0] for e in events if e["event"] == "failure"]
    result = first("result")
    out["result"] = {"verdict": result["groups"][0], "seconds": float(result["groups"][2])} if result else None
    out["test_errors"] = [e["line"] for e in events if e["event"] == "log" and
                          re.search(r"fail|error|grew|degraded|not running|contains", e["line"], re.I)][:20]
    base, after = first("baseline"), first("after")
    if base:
        out["test_baseline"] = {"fds": int(base["groups"][0]), "goroutines": int(base["groups"][1]),
                                "threads": int(base["groups"][2]), "t": round(base["t"] - t0, 1)}
    if after:
        out["test_after"] = {"cycles": int(after["groups"][0]), "fds": int(after["groups"][1]),
                             "goroutines": int(after["groups"][2]), "threads": int(after["groups"][3]),
                             "t": round(after["t"] - t0, 1)}
    if base and after:
        nb = nearest(samples, base["t"])
        if nb:
            pid = nb[1]["pid"]
            na = nearest(samples, after["t"], pid)
            leak = {"pid": pid, "seconds": round(after["t"] - base["t"], 1)}
            window = [(s["t"], r) for s in samples if base["t"] - 0.5 <= s["t"] <= after["t"] + 0.5
                      for r in s["rows"] if r["pid"] == pid]
            leak["samples"] = len(window)
            # The test takes its two samples after a settle (the drift check
            # interval + 3 s without churn); the medians of the sampler's
            # values over the $CHURN_SAMPLER_SETTLED_S (8) s before each are
            # the settled start and end. In between, the churn swings the
            # memory widely (Go's heap, musl's mappings), so the slope over
            # the window is context, not a leak measure by itself.
            settled = float(os.environ.get("CHURN_SAMPLER_SETTLED_S", "8"))

            def settled_median(t_end, key):
                values = sorted(r[key] for s in samples if t_end - settled - 0.5 <= s["t"] <= t_end + 0.5
                                for r in s["rows"] if r["pid"] == pid and key in r)
                return values[len(values) // 2] if values else None

            for key in ("VmRSS", "RssAnon", "Pss", "Pss_Anon", "LazyFree", "fds", "threads"):
                start = nb[1].get(key)
                end = na[1].get(key) if na else None
                item = {"start": start, "end": end, "delta": None if start is None or end is None else end - start,
                        "min": min((r.get(key, 0) for _, r in window), default=None),
                        "max": max((r.get(key, 0) for _, r in window), default=None),
                        "settled_start": settled_median(base["t"], key), "settled_end": settled_median(after["t"], key)}
                if item["settled_start"] is not None and item["settled_end"] is not None:
                    item["settled_delta"] = item["settled_end"] - item["settled_start"]
                slope = slope_per_min([(t, r[key]) for t, r in window if key in r])
                item["slope_per_min"] = None if slope is None else round(slope, 2)
                leak[key] = item
            snaps = [next((x for x in e.get("snapshots") or [] if x["pid"] == pid), None) for e in (base, after)]
            if all(snaps):
                a, b = snaps
                leak["fd_kinds"] = {k: [a["fds"].get(k, 0), b["fds"].get(k, 0)]
                                    for k in sorted(set(a["fds"]) | set(b["fds"]))}
                leak["map_kinds"] = {k: {key: [(a["maps"].get(k) or {}).get(key, 0), (b["maps"].get(k) or {}).get(key, 0)]
                                         for key in ("count", "Rss", "Anonymous", "LazyFree")}
                                     for k in sorted(set(a["maps"]) | set(b["maps"]))}
            if len(window) >= 2:
                cpu = window[-1][1]["ticks"] - window[0][1]["ticks"]
                leak["cpu_pct"] = round(cpu / CLK / max(window[-1][0] - window[0][0], 1e-9) * 100, 2)
            out["leak_phase"] = leak
    return out


def table(results_dir):
    runs = []
    for entry in sorted(os.listdir(results_dir)):
        m = re.match(r"churn-([a-z]+)-(\d+)$", entry)
        path = os.path.join(results_dir, entry, "churn-observe-summary.json")
        if m and os.path.exists(path):
            with open(path) as f:
                summary = json.load(f)
            status = None
            try:
                with open(os.path.join(results_dir, entry, "churn.status")) as f:
                    status = f.read().split()[-1]
            except (OSError, IndexError):
                pass
            runs.append((m.group(1), int(m.group(2)), summary, status))
    runs.sort(key=lambda r: (r[1], r[0] != "go"))
    rows = [
        ("verdict, time (s)", lambda s: "%s %s" % ((s.get("result") or {}).get("verdict"), (s.get("result") or {}).get("seconds"))),
        ("hot restart shutdowns", lambda s: ", ".join(s.get("shutdowns") or [])),
        ("daemon PIDs (samples)", lambda s: len(s.get("daemons") or [])),
        ("leak phase (s, samples)", lambda s: "%s, %s" % (dig(s, "leak_phase", "seconds"), dig(s, "leak_phase", "samples"))),
        ("test: fds start -> end", lambda s: "%s -> %s" % (dig(s, "test_baseline", "fds"), dig(s, "test_after", "fds"))),
        ("test: threads start -> end", lambda s: "%s -> %s" % (dig(s, "test_baseline", "threads"), dig(s, "test_after", "threads"))),
        ("test: goroutines start -> end", lambda s: "%s -> %s" % (dig(s, "test_baseline", "goroutines"), dig(s, "test_after", "goroutines"))),
    ]
    for key in ("fds", "threads"):
        rows.append(("sampler: %s start -> end (max)" % key, lambda s, k=key: "%s -> %s (%s)" % (
            dig(s, "leak_phase", k, "start"), dig(s, "leak_phase", k, "end"), dig(s, "leak_phase", k, "max"))))
    for key, label in (("VmRSS", "VmRSS"), ("RssAnon", "RssAnon"), ("Pss", "Pss"), ("Pss_Anon", "Pss_Anon"),
                       ("LazyFree", "LazyFree")):
        rows.append(("%s MB at the samples: start -> end (delta)" % label, lambda s, k=key: "%s -> %s (%s)" % (
            mb(dig(s, "leak_phase", k, "start")), mb(dig(s, "leak_phase", k, "end")), mb(dig(s, "leak_phase", k, "delta")))))
        rows.append(("%s MB settled: start -> end (delta)" % label, lambda s, k=key: "%s -> %s (%s)" % (
            mb(dig(s, "leak_phase", k, "settled_start")), mb(dig(s, "leak_phase", k, "settled_end")),
            mb(dig(s, "leak_phase", k, "settled_delta")))))
        rows.append(("%s MB min / max in the leak phase" % label, lambda s, k=key: "%s / %s" % (
            mb(dig(s, "leak_phase", k, "min")), mb(dig(s, "leak_phase", k, "max")))))
        rows.append(("%s slope over the leak phase KB/min" % label, lambda s, k=key: dig(s, "leak_phase", k, "slope_per_min")))
    rows += [
        ("daemon CPU over the leak phase (% core)", lambda s: dig(s, "leak_phase", "cpu_pct")),
        ("daemon THP_enabled (values seen)", lambda s: ", ".join(str(x) for x in s.get("thp_enabled") or []) or "-"),
        ("poller: requests, failed", lambda s: "%s, %s" % (dig(s, "poller", "requests"), dig(s, "poller", "failed"))),
        ("poller: slowest", lambda s: "; ".join("%s %s" % kv for kv in list((s.get("slowest") or {}).items())[:3])),
        ("poller: slow requests (>= 3 s)", lambda s: len(s.get("slow_requests") or [])),
    ]
    head = ["%s-%d" % (v, n) for v, n, _, _ in runs]
    lines = ["| measure | " + " | ".join(head) + " |", "|---|" + "---|" * len(head)]
    for label, fn in rows:
        lines.append("| %s | %s |" % (label, " | ".join(str(fn(s)) for _, _, s, _ in runs)))
    lines.append("| exit status | %s |" % " | ".join(str(st) for _, _, _, st in runs))
    extra = []
    for v, n, s, _ in runs:
        lp = s.get("leak_phase") or {}
        changed = {k: x for k, x in (lp.get("fd_kinds") or {}).items() if x[0] != x[1]}
        if lp.get("fd_kinds"):
            extra.append("%s-%d descriptors by kind, baseline -> after (changed only): %s" % (
                v, n, ", ".join("%s %d -> %d" % (k, x[0], x[1]) for k, x in changed.items()) or "none"))
        for k, x in (lp.get("map_kinds") or {}).items():
            if x["count"][0] != x["count"][1] or abs(x["Rss"][1] - x["Rss"][0]) >= 512:
                extra.append("%s-%d mappings %s: count %d -> %d, Rss %d -> %d kB, Anonymous %d -> %d kB, LazyFree %d -> %d kB" % (
                    v, n, k, x["count"][0], x["count"][1], x["Rss"][0], x["Rss"][1], x["Anonymous"][0], x["Anonymous"][1],
                    x.get("LazyFree", [0, 0])[0], x.get("LazyFree", [0, 0])[1]))
    for v, n, s, _ in runs:
        for item in (s.get("poll_failures") or [])[:10]:
            extra.append("%s-%d poll failure: %s" % (v, n, item))
        for item in (s.get("slow_requests") or [])[:10]:
            extra.append("%s-%d slow request: %s" % (v, n, item))
        for item in s.get("test_errors") or []:
            extra.append("%s-%d test: %s" % (v, n, item))
    text = "\n".join(lines + ([""] + extra if extra else []))
    with open(os.path.join(results_dir, "churn-summary.md"), "w") as f:
        f.write(text + "\n")
    with open(os.path.join(results_dir, "churn-summary.json"), "w") as f:
        json.dump([{"version": v, "n": n, "status": st, "summary": s} for v, n, s, st in runs], f, indent=1)
    print(text)
    return 0 if runs and all(st == "0" for _, _, _, st in runs) else 1


def dig(data, *path):
    for part in path:
        if not isinstance(data, dict) or part not in data:
            return None
        data = data[part]
    return data


def mb(kb):
    return None if kb is None else round(kb / 1024, 2)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "summary":
        sys.exit(table(sys.argv[2]))
    if len(sys.argv) == 3:
        observe(sys.argv[1], sys.argv[2])
        sys.exit(0)
    print(__doc__, file=sys.stderr)
    sys.exit(2)
