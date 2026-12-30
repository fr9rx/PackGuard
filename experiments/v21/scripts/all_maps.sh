#!/usr/bin/env bash
set -euo pipefail
usage="usage: all_maps.sh <work folder with packguard, add_maps and not_harmless.txt> <lists folder> <malware file without maps> <harmless file without maps> <rules>"
[ "$#" -eq 5 ] || { echo "$usage" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
cd "$1"
lists="$2" malware="$3" harmless="$4" rules="$5"
date +%T
touch found_m.txt
cat "$lists/count_m.txt" "$lists/added_m.txt" found_m.txt > listed_m.txt
for done in "$HOME"/pg-light/manifest/batch_*.verified; do
    batch="$(basename "$done" .verified)"
    find "$HOME/pg-light/parts/count/benign/${batch#batch_}" -name '*.tgz' | sort | sed 's/^/H /'
done | grep -vFf not_harmless.txt > listed_h.txt
wc -l listed_m.txt listed_h.txt
"$here/capped.sh" 1000M ./add_maps "$malware" malware.model 1 < listed_m.txt &
first=$!
"$here/capped.sh" 1700M ./add_maps "$harmless" harmless.model 2 < listed_h.txt
wait "$first"
date +%T
"$here/with_rules.sh" "$PWD" "$rules" "$lists/check.txt" "$lists/late.txt" "$lists/check.txt"
echo "all done"
