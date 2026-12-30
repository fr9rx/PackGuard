#!/usr/bin/env bash
set -euo pipefail
usage="usage: with_rules.sh <folder with packguard, malware.model and harmless.model> <rules> <list for the limits> <list to scan>..."
[ "$#" -ge 3 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
cd "$1"
rules="$2" check="$3"
shift 3
date +%T
for side in M H; do
    rm -rf "limits_$side"
    mkdir "limits_$side"
    { grep "^$side" "$check" || true; } | cut -c3- | xargs -r ln -s -t "limits_$side"
done
./packguard rules --model malware.model --set "$rules" -o ruled.model
"$here/capped.sh" 2500M ./packguard light --limits --model ruled.model --model harmless.model -j 3 -B limits_H limits_M 2>&1 | grep -v measured
date +%T
for list in "$@"; do
    name="$(basename "$list" .txt)"
    cut -c3- "$list" | "$here/capped.sh" 2500M ./packguard scan --mode light --model ruled.model --model harmless.model -j 3 --jobs \
        > "scan_$name.jsonl" 2> "scan_$name.err"
    "$here/capped.sh" 2500M python3 "$here/scan_table.py" "scan_$name.jsonl" "$list"
    date +%T
done
echo finished
