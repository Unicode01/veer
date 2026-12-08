#!/bin/sh
# cmp.sh rust.txt go.txt: per-program comparison of insns/processed/xlated.
awk '
function kv(s, k,   i, n, a, b) { n = split(s, a, " "); for (i = 1; i <= n; i++) { split(a[i], b, "="); if (b[1] == k) return b[2] } return "" }
FNR == NR && $1 == "PROG"   { key = $2 " " $3; r[key] = $0; order[++cnt] = key; next }
FNR != NR && $1 == "GOPROG" { key = $2 " " $3; g[key] = $0; next }
END {
  same = 0; diff = 0; missing = 0
  printf "%-16s %-48s %8s %8s %9s %9s %7s %7s\n", "case", "program", "insns_rs", "insns_go", "proc_rs", "proc_go", "xl_rs", "xl_go"
  for (i = 1; i <= cnt; i++) {
    key = order[i]
    if (!(key in g)) { print "MISSING_GO " key; missing++; continue }
    split(key, kk, " ")
    ri = kv(r[key], "insns"); gi = kv(g[key], "insns")
    rp = kv(r[key], "processed"); gp = kv(g[key], "processed")
    rx = kv(r[key], "xlated"); gx = kv(g[key], "xlated")
    rt = kv(r[key], "tag"); gt = kv(g[key], "tag"); if (rt == gt) tags++
    flag = (ri == gi && rp == gp && rx == gx && rt == gt) ? "" : "  <-- DIFF"
    if (flag == "") same++; else diff++
    printf "%-16s %-48s %8s %8s %9s %9s %7s %7s%s\n", kk[1], kk[2], ri, gi, rp, gp, rx, gx, flag
  }
  for (key in g) if (!(key in r)) { print "MISSING_RUST " key; missing++ }
  printf "SUMMARY identical=%d different=%d missing=%d\n", same, diff, missing
}' "$1" "$2"
