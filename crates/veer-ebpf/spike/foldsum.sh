#!/bin/sh
# foldsum.sh folded.txt nofold.txt: per case totals of raw/processed/xlated.
for f in "$1" "$2"; do
  awk -v f="$f" '$1=="PROG"{split($4,a,"=");split($5,b,"=");split($7,c,"="); i[$2]+=a[2]; p[$2]+=b[2]; x[$2]+=c[2]} END{for (k in i) printf "%s %s insns=%d processed=%d xlated=%d\n", f, k, i[k], p[k], x[k]}' "$f" | sort
done
