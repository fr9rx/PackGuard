#!/usr/bin/env bash
set -euo pipefail
usage="usage: changed_round.sh <new work folder> <work folder of the round before, with tried_*.jsonl> <rules of the round before> <rules now> <work folder of all_maps.sh>"
[ "$#" -eq 5 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
from="$(realpath "$2")" before="$(realpath "$3")" now="$(realpath "$4")" models="$(realpath "$5")"
mkdir -p "$1"
cd "$1"
date +%T
for done in "$HOME"/pg-light/manifest/batch_*.verified; do
    batch="$(basename "$done" .verified)"
    find "$HOME/pg-light/parts/count/benign/${batch#batch_}" -name '*.tgz' | sort
done | grep -vFf "$models/not_harmless.txt" | { grep -vFf <(cut -c3- "$models/found_m.txt") || true; } > all_h.txt
wc -l < all_h.txt
for side in m late check; do
    "$here/capped.sh" 2500M python3 "$here/try_changed.py" "$models/packguard" "$before" "$now" "$from/tried_$side.jsonl" --out "tried_$side.jsonl"
    date +%T
done
"$here/capped.sh" 2500M python3 "$here/try_changed.py" "$models/packguard" "$before" "$now" "$from/tried_h.jsonl" --more all_h.txt --out tried_h.jsonl
date +%T
echo "changed round done"
