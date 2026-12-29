#!/usr/bin/env bash
set -euo pipefail
usage="usage: weigh_all.sh <new work folder> <work folder of all_maps.sh> <lists folder> <rules> <paths of malware that is hard to find>"
[ "$#" -eq 5 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
from="$(realpath "$2")" lists="$(realpath "$3")" rules="$(realpath "$4")" hard="$(realpath "$5")"
mkdir -p "$1"
cd "$1"
date +%T
ln -sf "$from/packguard" "$from/malware.model" "$from/harmless.model" "$from/not_harmless.txt" .
for side in m h; do
    cut -c3- "$from/listed_$side.txt" | "$here/capped.sh" 2500M ./packguard rules --check "$rules" -j 3 - > "tried_$side.jsonl"
    date +%T
done
python3 "$here/set_points.py" "$rules" --malware tried_m.jsonl --harmless tried_h.jsonl --leave-out not_harmless.txt --hard "$hard" --out weighed.txt > points.txt
tail -1 points.txt
"$here/with_rules.sh" "$PWD" weighed.txt "$lists/check.txt" "$lists/late.txt" "$lists/check.txt"
echo "round done"
