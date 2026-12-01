#!/usr/bin/env python3
"""Phase 5e (docs/riir/phase5.md §9): compares the raw API and CLI dumps of
`ab_riir.py apidump` field by field and classifies every difference.

  ab_apicompare.py RESULTS_DIR [MORE_RESULTS_DIR...]
      reads each RESULTS_DIR/apidump-<run>.json and clidump-<run>.json
      (runs go-1, rust-1, go-2, rust-2, ...; the runs of a further
      directory are named go-1.2, rust-1.2, ...), writes apicompare.md and
      apicompare.json into the first directory and prints the summary; exit
      1 when a finding is left. The pair compared is the first directory's
      go-1 / rust-1; every other run is a control.

Normalization: the phase 3 one, reused from startup_driver.py (`normalize`:
the VOLATILE keys, *_ms, *_ns and *rss_bytes, the last_* and *_check_at
times, durations in text, the kernel runtime's retry history, persisted
plugin logs compared as distinct lines, /metrics sample values), plus
response headers (Date, Content-Length and the connection headers left out,
cookie values masked) and, for the CLI, the run directory and durations in
text.

Classification of each remaining difference of the pair, in this order:
  deviation      an intended deviation of RIIR.md §5.1 (DEVIATIONS)
  run-dependent  the same field also differs between two runs of one
                 version (any two Go runs; or any two Rust runs: marked
                 "Rust only"), or another Go run and Rust run agree there,
                 or a rule of RUN_RULES explains it (each with its reason)
  finding        anything else: every Go run agrees, every Rust run agrees,
                 and they differ (with the values as evidence)
An entry (one request or one command) takes the worst class of its
differences (finding > deviation > run-dependent > equal); one answered by
only one version is a finding.
"""
import difflib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True  # no __pycache__ beside the sources

import startup_driver as sd  # noqa: E402 - the phase 3 normalization, next to this file

# RIIR.md §5.1: (entry id, difference path, value text) regexes; reason.
DEVIATIONS = [
    (r"^GET /debug/pprof/", r"", r"", "§5.1: /debug/pprof keeps its paths and auth; an authorized request gets 501 (profile with perf)"),
    # Only the missing Accept-Encoding line (23 bytes on the wire); any other
    # difference in the probe client's request stays a finding.
    (r"^health: request heads at the server$", r"^/heads\[\d+\]@\d+$", r'^\["Accept-Encoding: gzip"\]\n\[\]$',
     "§5.1: net.http.request does not ask for gzip"),
    (r"^health: first probe per interface", r"^/interfaces/[^/]+/client_payload\[0\]$", r"^116\n93$",
     "§5.1: net.http.request does not ask for gzip (Accept-Encoding: gzip\\r\\n is 23 bytes)"),
    (r": veer version$", r"^/stdout", r"\b(go|rust)\d*: |\b(go|rust)1\.", "§5.1: the toolchain line (rust: instead of go:)"),
    (r": veer version --json$", r"^/stdout/go_version$", r"", "§5.1: go_version holds the Rust toolchain"),
    (r"^static: veer tls (fingerprint|regenerate) -h$", r"", r"", "§5.1: Go d136a63 panics here (exit 2); Rust prints the usage"),
]
# Differences that two runs of one version cannot show but that do not come
# from the daemon's code: (entry id, path, value text) regexes; reason.
RUN_RULES = [
    (r": veer version", r"^/stdout", r"\bveer [0-9a-f]{12}\b|\bv0\.0\.0-[0-9a-f]{12}\b|commit|build|revision|modified|nonce",
     "build identity: two different builds (version string, commit, build time, nonce)"),
    (r": veer version --json$", r"^/stdout/(version|commit|revision|build_id|build_time|commit_time|modified|nonce|module_version|vcs_\w+)$",
     r"", "build identity: two different builds"),
    (r"", r"_ms$", r"<volatile>",
     "a timing, not an output (phase 3 masks *_ms): Go omits the key when the duration is 0 (omitempty), "
     "so a pass under 1 ms leaves it out"),
]
TEXT_LIMIT = 2_000_000
SKIP_HEADERS = {"date", "content-length", "connection", "keep-alive", "transfer-encoding"}
RUN_DIR_RE = re.compile(r"/var/tmp/veer-(ab|5b)-\d+")
CLASS_ORDER = ("equal", "run-dependent", "deviation", "finding")


def load(dirs):
    """{run label: {"apidump": ..., "clidump": ..., "dir": ...}}."""
    runs = {}
    for index, results in enumerate(dirs, 1):
        for name in sorted(os.listdir(results)):
            m = re.match(r"(apidump|clidump)-(\w+-\d+)\.json$", name)
            if m:
                label = m.group(2) + ("" if index == 1 else ".%d" % index)
                with open(os.path.join(results, name), encoding="utf-8") as f:
                    runs.setdefault(label, {"dir": results})[m.group(1)] = json.load(f)
    return runs


# --- normalization ------------------------------------------------------------

def headers_view(headers):
    out = {}
    for name, value in headers or []:
        if name in SKIP_HEADERS:
            continue
        if name == "set-cookie":
            value = re.sub(r"^([^=]+)=[^;]*", r"\1=<value>", value)
            value = re.sub(r"(?i)(expires=)[^;]*", r"\1<time>", value)
        out.setdefault(name, []).append(value)
    return out


def api_view(item):
    """One request, normalized: startup_driver.normalize on the body, plus
    the headers."""
    route = item["path"].split("?")[0]
    ctype = dict(item.get("headers") or []).get("content-type", "")
    if item.get("body") is None:
        out = {"route": route, "status": item["status"], "content_type": ctype, "body_sha256": item["sha256"],
               "body_bytes": item["bytes"]}
    else:
        out = sd.normalize(route, item["status"], {"Content-Type": ctype}, item["body"].encode("utf-8"))
        if "body_sha256" in out and len(item["body"]) <= TEXT_LIMIT:
            # Large text (the panel's files): compared line by line.
            out.pop("body_sha256")
            out.pop("body_bytes", None)
            out["body_lines"] = item["body"].splitlines()
    out["route"] = item["id"]
    out["headers"] = headers_view(item.get("headers"))
    return out


def text_view(text):
    text = RUN_DIR_RE.sub("<rundir>", text or "")
    text = re.sub(r"\bpid \d+", "pid <n>", text)
    try:
        return sd.mask(json.loads(text))
    except ValueError:
        pass
    return [sd.DURATION_RE.sub("<dur>", line) for line in text.splitlines()]


TRACE_RE = re.compile(r"^(\d+\.\d+) (\S+)\s+(In|Out|M|P|B)?\s*IP (\S+)\.(\d+) > (\S+)\.(\d+): Flags \[([^\]]*)\].*?length (\d+)")


def health_views(results, meta):
    """The health probes of a run as two pseudo entries: the request heads
    the HTTP server got (distinct, with the probe client's headers), and
    the payload sizes of each interface's first probe connection (the
    client's segments, the server's), from the tcpdump trace; the order of
    the FIN and ACK packets moves between runs and is left out."""
    health = meta.get("health") or {}
    heads = sorted({r.get("head", "") for r in health.get("requests") or []})
    out = {"health: request heads at the server": {"heads": [h.splitlines() for h in heads]}}
    conns = {}
    try:
        with open(os.path.join(results, health.get("trace") or "-"), encoding="utf-8", errors="replace") as f:
            for line in f:
                m = TRACE_RE.match(line)
                if not m:
                    continue
                _t, iface, _dir, src, sport, dst, dport, flags, length = m.groups()
                client = (src, sport) if dport == "8080" else (dst, dport)
                key = (iface, client)
                conns.setdefault(key, []).append(("c>s" if dport == "8080" else "s>c", flags, int(length)))
    except OSError:
        return out
    first = {}
    for (iface, _client), packets in conns.items():
        if iface not in first:
            first[iface] = {"syn": sum(1 for d, f, _ in packets if f == "S"),
                            "client_payload": [n for d, _, n in packets if d == "c>s" and n],
                            "server_payload": [n for d, _, n in packets if d == "s>c" and n]}
    # A trace read outside abx names the links by the reader's ifindexes
    # (the first runs did): left out.
    if first and all(re.match(r"^(wgp\d+|outside|lo)$", iface) for iface in first):
        out["health: first probe per interface (payload bytes)"] = {"interfaces": first}
    return out


def cli_view(item):
    return {"rc": item.get("rc"), "error": item.get("error"), "stdout": text_view(item.get("stdout")),
            "stderr": text_view(item.get("stderr"))}


# --- differences ----------------------------------------------------------------

def is_lines(value):
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def differences(a, b, path=""):
    """[(path, a, b)]: startup_driver.diff, except that lists of text lines
    are compared as text (one entry per changed hunk, path@line)."""
    if is_lines(a) and is_lines(b) and (len(a) > 1 or len(b) > 1):
        out = []
        matcher = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
        for tag, i1, i2, j1, j2 in matcher.get_opcodes():
            if tag != "equal":
                out.append(("%s@%d" % (path, i1), a[i1:i2][:12], b[j1:j2][:12]))
        return out
    if type(a) is not type(b):
        return [(path or "/", a, b)]
    if isinstance(a, dict):
        out = []
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append((path + "/" + k, a.get(k, "<absent>"), b.get(k, "<absent>")))
            else:
                out.extend(differences(a[k], b[k], path + "/" + k))
        return out
    if isinstance(a, list):
        if len(a) != len(b):
            out = [(path + "[len]", len(a), len(b))]
            return out + [d for i, (x, y) in enumerate(zip(a, b)) for d in differences(x, y, "%s[%d]" % (path, i))]
        return [d for i, (x, y) in enumerate(zip(a, b)) for d in differences(x, y, "%s[%d]" % (path, i))]
    return [] if a == b else [(path or "/", a, b)]


def general(path):
    return re.sub(r"@\d+", "@*", re.sub(r"\[\d+\]", "[*]", path))


def covered(path, paths):
    """Whether a difference at `path` (generalized) is among `paths`, itself
    or through a parent (a whole object or list that differs)."""
    gp = general(path)
    return any(gp == q or gp.startswith((q + "/", q + "[", q + "@")) for q in paths)


def diff_runs(views_a, views_b):
    """{entry id: [(path, a, b)]} for the entries of both, plus the ids only
    one has."""
    out = {}
    for key in views_a:
        if key in views_b:
            d = differences(views_a[key], views_b[key])
            if d:
                out[key] = d
    return out, sorted(set(views_a) - set(views_b)), sorted(set(views_b) - set(views_a))


def short(value, limit=300):
    text = json.dumps(value, sort_keys=True, ensure_ascii=False)
    return text if len(text) <= limit else text[:limit - 3] + "..."


def rule_match(rules, key, path, a, b):
    text = short(a, 100000) + "\n" + short(b, 100000)
    for id_re, path_re, value_re, reason in rules:
        if re.search(id_re, key) and re.search(path_re, path) and (not value_re or re.search(value_re, text)):
            return reason
    return None


def classify(kind, views, ref, cand, gos, rusts):
    """The entries of ref vs cand, each difference classified against the
    other runs (gos, rusts: every run of each version)."""
    main, only_ref, only_cand = diff_runs(views[ref], views[cand])

    def paths(a, b):
        d, _, _ = diff_runs(views[a], views[b])
        return (a, b, {k: {general(p) for p, _, _ in v} for k, v in d.items()})
    controls = [("go",) + paths(a, b) for i, a in enumerate(gos) for b in gos[i + 1:]]
    controls += [("rust",) + paths(a, b) for i, a in enumerate(rusts) for b in rusts[i + 1:]]
    cross = [paths(a, b) for a in gos for b in rusts if (a, b) != (ref, cand)]
    entries = []
    for key in list(views[ref]) + [k for k in views[cand] if k not in views[ref]]:
        if key in only_ref or key in only_cand:
            entries.append({"id": key, "class": "finding", "diffs": [{
                "path": "/", "class": "finding",
                "reason": "answered only by %s" % (ref if key in only_ref else cand)}]})
            continue
        diffs = []
        for path, a, b in main.get(key, []):
            item = {"path": path, ref: a, cand: b}
            reason = rule_match(DEVIATIONS, key, path, a, b)
            if reason:
                item.update({"class": "deviation", "reason": reason})
            else:
                for label, ca, cb, cdiffs in controls:
                    if key in views[ca] and key in views[cb] and covered(path, cdiffs.get(key, ())):
                        item.update({"class": "run-dependent",
                                     "reason": "also differs between %s/%s%s" % (ca, cb, " (Rust only: Go stable)" if label == "rust" else "")})
                        break
                else:
                    agree = [(ca, cb) for ca, cb, cdiffs in cross
                             if key in views[ca] and key in views[cb] and not covered(path, cdiffs.get(key, ()))]
                    if agree:
                        item.update({"class": "run-dependent", "reason": "not reproduced: %s and %s agree here" % agree[0]})
                    else:
                        reason = rule_match(RUN_RULES, key, path, a, b)
                        item.update({"class": "run-dependent", "reason": reason} if reason else {"class": "finding"})
            diffs.append(item)
        worst = max([CLASS_ORDER.index(d["class"]) for d in diffs] or [0])
        entries.append({"id": key, "class": CLASS_ORDER[worst], "diffs": diffs})
    return entries


# --- report ---------------------------------------------------------------------

def counts(entries):
    out = {c: 0 for c in CLASS_ORDER}
    for e in entries:
        out[e["class"]] += 1
    return out


def report_lines(title, entries, ref, cand, groups=None):
    c = counts(entries)
    lines = ["## %s: %s vs %s" % (title, ref, cand), "",
             "%d entries: %d equal, %d deviation, %d run-dependent, %d finding" % (
                 len(entries), c["equal"], c["deviation"], c["run-dependent"], c["finding"]), ""]
    if groups:
        lines += ["| group | entries | equal | deviation | run-dependent | finding |", "|---|---|---|---|---|---|"]
        for group in sorted({groups.get(e["id"], "") for e in entries}):
            g = [e for e in entries if groups.get(e["id"], "") == group]
            gc = counts(g)
            lines.append("| %s | %d | %d | %d | %d | %d |" % (group or "-", len(g), gc["equal"], gc["deviation"],
                                                              gc["run-dependent"], gc["finding"]))
        lines.append("")
    for cls in ("finding", "deviation", "run-dependent"):
        chosen = [e for e in entries if e["class"] == cls]
        if not chosen:
            continue
        lines.append("### %s (%d)" % (cls, len(chosen)))
        for e in chosen:
            lines.append("- `%s`" % e["id"])
            for d in e["diffs"][:10]:
                if d["class"] == "equal":
                    continue
                values = "" if "reason" in d and d["class"] != "finding" and len(short(d.get(ref), 10**6)) > 200 else \
                    " %s=%s %s=%s" % (ref, short(d.get(ref), 240), cand, short(d.get(cand), 240))
                lines.append("  - [%s] `%s`%s%s" % (d["class"], d["path"], values,
                                                   (" — " + d["reason"]) if d.get("reason") else ""))
            if len(e["diffs"]) > 10:
                lines.append("  - ... %d more" % (len(e["diffs"]) - 10))
        lines.append("")
    return lines


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    results = argv[1]
    runs = load(argv[1:])
    ref, cand = "go-1", "rust-1"
    gos = sorted(k for k in runs if k.startswith("go-"))
    rusts = sorted(k for k in runs if k.startswith("rust-"))
    missing = [r for r in (ref, cand) if r not in runs]
    if missing:
        print("missing runs:", missing, "have:", sorted(runs))
        return 2
    api_views, cli_views, groups, meta = {}, {}, {}, {}
    for label, data in runs.items():
        api = data.get("apidump") or {}
        cli = data.get("clidump") or {}
        meta[label] = {k: api.get(k) for k in ("binary", "readyz_s", "plugins_active_s", "dump_s", "errors", "stop_s",
                                               "left_after_stop", "webui")}
        meta[label]["log"] = {k: (api.get("log") or {}).get(k) for k in ("error_count", "panic")}
        api_views[label] = {}
        for item in api.get("entries") or []:
            api_views[label][item["id"]] = api_view(item)
            groups[item["id"]] = item.get("group", "")
        if api.get("health"):
            for key, view in health_views(data["dir"], api).items():
                api_views[label][key] = view
                groups[key] = "health probes"
        cli_views[label] = {item["id"]: cli_view(item) for item in cli.get("entries") or []}
    api_entries = classify("api", api_views, ref, cand, gos, rusts)
    cli_entries = classify("cli", cli_views, ref, cand, gos, rusts)
    for e in cli_entries:
        groups[e["id"]] = e["id"].split(":")[0]
    lines = ["# 5e functional comparison", "", "Runs: " + ", ".join(
        "%s (%s; readyz %s s; %s requests; errors %s)" % (k, v.get("binary"), v.get("readyz_s"),
                                                          len(api_views.get(k, {})), v.get("errors") or "none")
        for k, v in sorted(meta.items())), ""]
    lines += report_lines("API", api_entries, ref, cand, groups)
    lines += report_lines("CLI", cli_entries, ref, cand, groups)
    text = "\n".join(lines)
    with open(os.path.join(results, "apicompare.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write(text + "\n")
    with open(os.path.join(results, "apicompare.json"), "w", encoding="utf-8") as f:
        json.dump({"pair": [ref, cand], "runs": meta, "api": api_entries, "cli": cli_entries,
                   "counts": {"api": counts(api_entries), "cli": counts(cli_entries)}}, f, indent=1, ensure_ascii=False)
    print("\n".join(lines[:4]))
    for title, entries in (("API", api_entries), ("CLI", cli_entries)):
        c = counts(entries)
        print("%s: %d entries: %d equal, %d deviation, %d run-dependent, %d finding" % (
            title, len(entries), c["equal"], c["deviation"], c["run-dependent"], c["finding"]))
        for e in entries:
            if e["class"] == "finding":
                print("  finding:", e["id"], "|", "; ".join("%s %s -> %s" % (d["path"], short(d.get(ref), 120), short(d.get(cand), 120))
                                                         for d in e["diffs"] if d["class"] == "finding")[:600])
    return 1 if any(e["class"] == "finding" for e in api_entries + cli_entries) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
