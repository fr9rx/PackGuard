#!/usr/bin/env bash
set -euo pipefail
usage="usage: last_round.sh <work folder with packguard, add_maps, not_harmless.txt and found_m.txt> <work folder of changed_round.sh> <rules> <hard malware> <lists folder> <malware file without maps> <harmless file without maps>"
[ "$#" -eq 7 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
work="$(realpath "$1")" tried="$(realpath "$2")" rules="$(realpath "$3")" hard="$(realpath "$4")"
cd "$work"
if [ ! -s chosen.txt ]; then
    "$here/capped.sh" 2500M python3 "$here/set_points.py" "$rules" --malware "$tried/tried_m.jsonl" --harmless "$tried/tried_h.jsonl" \
        --leave-out not_harmless.txt --hard "$hard" --out chosen.txt > points.txt
    tail -1 points.txt
fi
"$here/all_maps.sh" "$work" "$5" "$6" "$7" chosen.txt
