#!/usr/bin/env bash
set -euo pipefail
usage="usage: strict.sh <new work folder> <folder with packguard, add_maps, harmless.model and not_harmless.txt> <folder with tried_m.jsonl and tried_h.jsonl> <rules> <hard malware> <lists folder> <malware file without maps, of count_m.txt alone> <percent for set_points.py --alarms>"
[ "$#" -eq 8 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
from="$(realpath "$2")" tried="$(realpath "$3")" rules="$(realpath "$4")" hard="$(realpath "$5")" lists="$(realpath "$6")" malware="$(realpath "$7")"
mkdir -p "$1"
cd "$1"
date +%T
ln -sf "$from/packguard" "$from/harmless.model" .
{ cat "$from/not_harmless.txt"; cut -c3- "$lists/added_m.txt"; [ ! -s "$from/found_m.txt" ] || cut -c3- "$from/found_m.txt"; } | sort -u > left_out.txt
"$here/capped.sh" 1000M "$from/add_maps" "$malware" malware.model 1 < "$lists/count_m.txt"
"$here/capped.sh" 2500M python3 "$here/set_points.py" "$rules" --malware "$tried/tried_m.jsonl" --harmless "$tried/tried_h.jsonl" --leave-out left_out.txt \
    --hard "$hard" --alarms "$8" --worth 0.7 --out weighed.txt > points.txt
tail -1 points.txt
"$here/with_rules.sh" "$PWD" weighed.txt "$lists/check.txt" "$lists/late.txt" "$lists/check.txt"
echo "strict round done"
